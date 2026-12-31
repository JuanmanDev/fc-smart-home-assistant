"""DataUpdateCoordinator for FC SmartHome.

Event-first design:
- every cycle pulls device list + statuses + history deltas
- the first poll after a (re)start only primes the state: events that
  happened before are recorded, not replayed as new triggers
- new history entries fire the bus event and the EventEntity immediately
- keeps an in-memory access-log ring buffer per device (who/how/when)
- tracks bell rings (doorbell playing state) for binary_sensor exposure
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

try:  # pragma: no cover - HA runtime
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant
    from homeassistant.exceptions import ConfigEntryAuthFailed
    from homeassistant.helpers.update_coordinator import (
        DataUpdateCoordinator,
        UpdateFailed,
    )

    _HA_AVAILABLE = True
except ImportError:  # library-only environment (CLI, tests)
    _HA_AVAILABLE = False
    ConfigEntry = HomeAssistant = None

    class DataUpdateCoordinator:  # type: ignore[no-redef]
        def __init__(self, *args, **kwargs):
            self.hass = kwargs.get("hass")
            self.name = kwargs.get("name")

        def __getattr__(self, item):
            raise RuntimeError("Home Assistant runtime required")

    class UpdateFailed(Exception):  # type: ignore[no-redef]
        pass

    class ConfigEntryAuthFailed(Exception):  # type: ignore[no-redef]
        pass

from .api.client import FcClient
from .api.errors import FcAuthError, FcError
from .api.models import Device, LockEvent, LockEventType, LockStatus, UnlockMethod
from .const import DEFAULT_POLL_INTERVAL, EVENT_FC_EVENT
from .local.ble import _normalize as normalize_mac

_LOGGER = logging.getLogger(__name__)

ACCESS_LOG_MAX = 200
BELL_LATCH_SECONDS = 30
# history polling window (ms): fetch the last 7 days each cycle — the
# vendor API needs a millis-epoch fromTime (seconds values return the
# full history; verified live 2026-09-11) and the pipeline dedups events
HISTORY_POLL_WINDOW_MS = 7 * 86_400_000
# the lock re-locks itself shortly after each unlock
RELOCK_SECONDS = 10
# one unlock is reported by the cloud and by the lock's own BLE records;
# reports of the same type this close together are the same event
SAME_EVENT_SECONDS = 60
# advertisements arrive about once a second; refresh entities at most this often
BLE_STATE_INTERVAL = 30


def device_ble_mac(device: Device | None) -> str | None:
    """BLE address of a device in the AA:BB:CC:DD:EE:FF form HA uses.

    The cloud sends raw hex (AABBCCDDEEFF), which never matches the
    addresses reported by Home Assistant's bluetooth integration.
    """
    if device is None:
        return None
    mac = device.capabilities.get("bleMac") or device.capabilities.get("mac")
    return normalize_mac(str(mac)) if mac else None


_EPOCH = datetime.fromtimestamp(0, tz=timezone.utc)


def _entry_time(entry: dict) -> datetime:
    """Timestamp of an access-log entry (epoch when missing)."""
    value = entry.get("timestamp")
    return datetime.fromisoformat(value) if value else _EPOCH


def _event_source(ev: LockEvent) -> str:
    return "cloud" if "messageKey" in ev.raw else "lock"


def _log_entry(ev: LockEvent) -> dict:
    return {**ev.to_dict(), "source": _event_source(ev)}


class FcCoordinator(DataUpdateCoordinator):
    """Coordinator keeping device list + statuses + events in memory."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client: FcClient) -> None:
        self.entry = entry
        self.client = client
        self.devices: dict[str, Device] = {}
        self.statuses: dict[str, LockStatus] = {}
        self.last_event: dict[str, LockEvent | None] = {}
        self.access_log: dict[str, deque[dict]] = {}
        self.bell_active: dict[str, float] = {}
        self._seen_log_ids: dict[str, set] = {}
        self.doorbell_last_ring: dict[str, datetime | None] = {}
        self.doorbell_ring_count: dict[str, int] = {}
        self.signal_strengths: dict[str, int] = {}
        self.last_unlock_user: dict[str, str | None] = {}
        self.last_unlock_method: dict[str, str | None] = {}
        self.last_unlock_time: dict[str, datetime | None] = {}
        self.last_alarm: dict[str, str | None] = {}
        self.ble_last_seen: dict[str, float] = {}
        self.device_firmware: dict[str, str | None] = {}
        self.device_model: dict[str, str | None] = {}
        self.user_cache: dict[str, dict[int, str]] = {}
        self.router: Any | None = None
        self._primed: set[str] = set()
        self._event_listeners: dict[str, list[Callable[[LockEvent], None]]] = {}
        self._timers: dict[str, asyncio.TimerHandle] = {}
        self._last_ble_state: dict[str, float] = {}
        interval = entry.options.get("poll_interval", DEFAULT_POLL_INTERVAL)
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name="FC SmartHome",
            update_interval=timedelta(seconds=max(15, int(interval))),
        )

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            await self.client.ensure_logged_in()
            devices = await self.client.get_devices()
            if devices or not self.devices:
                self.devices = {d.device_id: d for d in devices}
            for device_id in list(self.devices):
                await self._async_update_device(device_id)
        except FcAuthError as err:
            raise ConfigEntryAuthFailed(f"FC SmartHome auth failed: {err}") from err
        except FcError as err:
            raise UpdateFailed(f"FC SmartHome update failed: {err}") from err
        self._expire_bells()
        return {
            "devices": self.devices,
            "statuses": self.statuses,
            "last_event": self.last_event,
        }

    async def _async_update_device(self, device_id: str) -> None:
        """Refresh one device; a failing call keeps its previous data."""
        try:
            # user list once per device: lets get_history enrich
            # UnlockMethod.UNKNOWN events (cloud only reports the
            # credential owner; the user list has the type)
            await self.client._ensure_user_cache(device_id)
            # history first: unlock events feed the auto-relock
            # window used by get_device_status
            events = await self.client.get_history(
                device_id,
                limit=30,
                from_ms=int(time.time() * 1000) - HISTORY_POLL_WINDOW_MS,
            )
            self._process_new_events(device_id, events, fire=device_id in self._primed)
            self._primed.add(device_id)
        except FcAuthError:
            raise
        except FcError as err:
            _LOGGER.debug("history fetch failed for %s: %s", device_id, err)
        try:
            status = await self.client.get_device_status(device_id)
        except FcAuthError:
            raise
        except FcError as err:
            _LOGGER.debug("status fetch failed for %s: %s", device_id, err)
            return
        # RSSI only comes from BLE advertisements
        status.signal = self.signal_strengths.get(device_id)
        self.statuses[device_id] = status

    async def async_shutdown(self) -> None:
        """Cancel pending timers when the entry unloads."""
        for timer in self._timers.values():
            timer.cancel()
        self._timers.clear()
        await super().async_shutdown()

    def _notify_entities(self) -> None:
        """Write entity states now instead of waiting for the next poll."""
        if _HA_AVAILABLE:
            self.async_update_listeners()

    def _call_later(self, key: str, delay: float, action: Callable[[], None]) -> None:
        """Run action after delay, replacing a pending timer with the same key."""
        if not _HA_AVAILABLE:
            return
        if (pending := self._timers.pop(key, None)) is not None:
            pending.cancel()

        def _run() -> None:
            self._timers.pop(key, None)
            action()
            self.async_update_listeners()

        self._timers[key] = self.hass.loop.call_later(delay, _run)

    def add_event_listener(
        self, device_id: str, listener: Callable[[LockEvent], None]
    ) -> Callable[[], None]:
        """Call listener for every new event of a device; returns the remover."""
        listeners = self._event_listeners.setdefault(device_id, [])
        listeners.append(listener)
        return lambda: listeners.remove(listener)

    def _expire_bells(self) -> None:
        now = time.time()
        expired = [
            device_id
            for device_id, ts in self.bell_active.items()
            if now - ts > BELL_LATCH_SECONDS
        ]
        for device_id in expired:
            self.bell_active.pop(device_id, None)

    def _process_new_events(
        self,
        device_id: str,
        events: list[LockEvent],
        fire: bool = True,
        only_newer: bool = False,
    ) -> int:
        """Record events not seen before; returns how many were new.

        fire=False records them silently (history from before the start).
        only_newer=True fires just the events newer than everything already
        known, for sources that also return older history.
        """
        seen = self._seen_log_ids.setdefault(device_id, set())
        log = self.access_log.setdefault(device_id, deque(maxlen=ACCESS_LOG_MAX))
        known = list(log)
        newest_known = _entry_time(known[0]) if known else _EPOCH
        fresh: list[LockEvent] = []
        for ev in events:
            key = self._event_key(ev)
            if key in seen:
                continue
            seen.add(key)
            if not self._is_cross_source_duplicate(ev, known):
                fresh.append(ev)
        if not fresh:
            return 0
        fresh.sort(key=lambda ev: ev.timestamp or _EPOCH)
        merged = [_log_entry(ev) for ev in reversed(fresh)] + known
        merged.sort(key=_entry_time, reverse=True)
        log.clear()
        log.extend(merged[:ACCESS_LOG_MAX])
        last = self.last_event.get(device_id)
        if last is None or (fresh[-1].timestamp or _EPOCH) >= (last.timestamp or _EPOCH):
            self.last_event[device_id] = fresh[-1]
        # oldest first, so per-event state ends up with the newest value
        for ev in fresh:
            self._track_state(ev)
            if fire and (not only_newer or (ev.timestamp or _EPOCH) >= newest_known):
                self._fire_event(ev)
        return len(fresh)

    @staticmethod
    def _is_cross_source_duplicate(ev: LockEvent, known: list[dict]) -> bool:
        """True when the other source (cloud or lock) already reported ev."""
        if ev.timestamp is None:
            return False
        source = _event_source(ev)
        for entry in known:
            if (
                entry.get("source") != source
                and not entry.get("confirmed")
                and entry["event_type"] == ev.type.value
                and abs((_entry_time(entry) - ev.timestamp).total_seconds())
                <= SAME_EVENT_SECONDS
            ):
                # one report confirms one entry: a second real unlock within
                # the same minute is still recorded
                entry["confirmed"] = True
                return True
        return False

    @staticmethod
    def _event_key(ev: LockEvent) -> tuple:
        # no method here: it is derived from the lock's user list, so it
        # changes when a user is deleted and old events would look new
        return (
            ev.timestamp.isoformat() if ev.timestamp else "",
            ev.type.value,
            ev.user_id or "",
            str(ev.raw.get("id", "")),
        )

    def _fire_event(self, ev: LockEvent) -> None:
        device_id = ev.device_id
        payload = {
            "device_id": device_id,
            "device_name": (
                self.devices[device_id].name if device_id in self.devices else device_id
            ),
            "event_type": ev.type.value,
            "method": ev.method.value if ev.method else None,
            "user": ev.user,
            "user_id": ev.user_id,
            "remote": ev.remote,
            "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
            "description": ev.description,
        }
        if ev.type is LockEventType.BELL:
            self.bell_active[device_id] = time.time()
            self._call_later(
                f"bell_{device_id}", BELL_LATCH_SECONDS + 1, self._expire_bells
            )
        hass_obj = self.__dict__.get("hass")
        if hass_obj and hasattr(hass_obj, "bus") and hasattr(hass_obj.bus, "async_fire"):
            hass_obj.bus.async_fire(EVENT_FC_EVENT, payload)
        for listener in list(self.__dict__.get("_event_listeners", {}).get(device_id, ())):
            listener(ev)

    def _track_state(self, ev: LockEvent) -> None:
        """Update last unlock / last ring / ring count from one new event."""
        device_id = ev.device_id
        if ev.type is LockEventType.BELL:
            prev_ring = self.doorbell_last_ring.get(device_id)
            # keep the NEWEST ring timestamp (older events may fire after
            # newer ones during history backfill)
            if prev_ring is None or (ev.timestamp and ev.timestamp > prev_ring):
                self.doorbell_last_ring[device_id] = (
                    ev.timestamp or datetime.now(timezone.utc)
                )
            self.doorbell_ring_count[device_id] = (
                self.doorbell_ring_count.get(device_id, 0) + 1
            )
        if ev.type is LockEventType.UNLOCKED:
            prev_time = self.last_unlock_time.get(device_id)
            if ev.timestamp and (prev_time is None or ev.timestamp > prev_time):
                self.last_unlock_time[device_id] = ev.timestamp
                self.last_unlock_user[device_id] = ev.user or (
                    f"User {ev.user_id}" if ev.user_id else None
                )
                self.last_unlock_method[device_id] = (
                    ev.method.value if ev.method else "unknown"
                )

    def trigger_doorbell(self, device_id: str) -> None:
        """Explicitly trigger a doorbell ringing event."""
        now_dt = datetime.now(timezone.utc)
        _LOGGER.info("Doorbell ringing triggered for %s", device_id)
        ev = LockEvent(
            type=LockEventType.BELL,
            device_id=device_id,
            timestamp=now_dt,
            description="Doorbell ringing",
        )
        self._process_new_events(device_id, [ev])
        self._notify_entities()

    def prime_from_history(self, device_id: str, events: list[LockEvent]) -> None:
        """Derive session-state (last unlock, last bell, ring count) from
        the full cloud history so sensors are correct right after load,
        instead of accumulating them only from events seen this session."""
        unlocks = [e for e in events if e.type is LockEventType.UNLOCKED and e.timestamp]
        bells = [e for e in events if e.type is LockEventType.BELL and e.timestamp]
        if unlocks:
            newest = max(unlocks, key=lambda e: e.timestamp)
            self.last_unlock_time[device_id] = newest.timestamp
            self.last_unlock_user[device_id] = newest.user or (
                f"User {newest.user_id}" if newest.user_id else None
            )
            self.last_unlock_method[device_id] = (
                newest.method.value if newest.method else "unknown"
            )
        if bells:
            newest_bell = max(bells, key=lambda e: e.timestamp)
            prev = self.doorbell_last_ring.get(device_id)
            if prev is None or newest_bell.timestamp > prev:
                self.doorbell_last_ring[device_id] = newest_bell.timestamp
        # count all bells present in the retained access log (covers
        # restarts: the count continues from history instead of resetting)
        log = self.access_log.get(device_id)
        known_bells = sum(
            1 for e in log or [] if e.get("event_type") == LockEventType.BELL.value
        )
        if known_bells > self.doorbell_ring_count.get(device_id, 0):
            self.doorbell_ring_count[device_id] = known_bells

    def handle_ble_advertisement(self, device_id: str, service_info: Any) -> None:
        """Handle incoming BLE advertisement from HA bluetooth scanner.

        Passive on purpose: opening a GATT session on every wake-up would
        drain the lock's battery and compete with unlock commands. Records
        are read over BLE only on request (Sync button / fetch_history).
        """
        now = time.time()
        self.ble_last_seen[device_id] = now

        rssi = getattr(service_info, "rssi", None)
        if rssi is not None:
            self.signal_strengths[device_id] = rssi
            if device_id in self.statuses:
                self.statuses[device_id].signal = rssi

        # HA replays cached advertisements when the callback is registered
        adv_time = getattr(service_info, "time", None)
        is_stale = adv_time is not None and abs(time.monotonic() - adv_time) > 10.0

        mfg = getattr(service_info, "manufacturer_data", {}) or {}
        data = mfg.get(0x0802)
        if data and len(data) >= 15:
            _LOGGER.debug(
                "BLE adv for %s: rssi=%s status=0x%02x full=%s",
                device_id, rssi, data[14], data.hex(),
            )
            ringing = bool(data[14] & 0x42) or (len(data) > 15 and data[15] == 1)
            # these bits are not confirmed on hardware: ring only when they
            # change, so a constantly set bit cannot ring over and over
            ring_bits = self.__dict__.setdefault("_ble_ring_bits", {})
            was_ringing = ring_bits.get(device_id, False)
            ring_bits[device_id] = ringing
            latched = now - self.bell_active.get(device_id, 0) < BELL_LATCH_SECONDS
            if ringing and not was_ringing and not is_stale and not latched:
                self.trigger_doorbell(device_id)

        last_states = self.__dict__.setdefault("_last_ble_state", {})
        if now - last_states.get(device_id, 0) >= BLE_STATE_INTERVAL:
            last_states[device_id] = now
            self._notify_entities()

    def _set_locked(self, device_id: str) -> None:
        if device_id in self.statuses:
            self.statuses[device_id].locked = True

    async def async_sync_ble_records(self, device_id: str) -> list[dict]:
        """Query lock over BLE for records, diagnostics, battery and user info."""
        if not self.router or not self.router.ble_manager:
            _LOGGER.debug("BLE sync skipped: no ble_manager for %s", device_id)
            return []
        dev = self.devices.get(device_id)
        if not dev:
            return []
        ble_mac = device_ble_mac(dev)
        if not ble_mac:
            return []

        _LOGGER.debug("Starting BLE sync for %s (%s)", device_id, ble_mac)
        try:
            transport = await self.router.ble_manager.transport(ble_mac)
            # handshake identity = deviceBindUserId (verified from the app
            # bundle: $plugin.* calls all pass device.deviceBindUserId);
            # fall back to the transport's bound lock_id then deviceuuid
            bind_uid = (
                (dev.raw.get("deviceBindUserId") if dev else None)
                or dev.capabilities.get("deviceBindUserId")
            )
            identity = bind_uid or getattr(transport, "lock_id", None) or device_id
            info = await transport.handshake(user_id_str=identity)
            _LOGGER.debug("BLE handshake success for %s: %s", device_id, info)

            if info.get("firmware_version"):
                self.device_firmware[device_id] = info["firmware_version"]
            if info.get("model"):
                self.device_model[device_id] = info["model"]

            wake_source = info.get("wake_source")
            if wake_source is not None and wake_source != 0:
                _LOGGER.info(
                    "Lock %s wake source: 0x%04x (%d)",
                    device_id,
                    wake_source,
                    wake_source,
                )
                if wake_source == 2 or (wake_source & 0x02):
                    self.trigger_doorbell(device_id)

            # Read device info (battery & firmware diagnostics)
            try:
                dev_info = await transport.read_device_info()
                _LOGGER.debug("BLE device info for %s: %s", device_id, dev_info)
                if dev_info and 1 in dev_info:
                    bat = dev_info[1]
                    if isinstance(bat, int) and 0 <= bat <= 100:
                        if device_id in self.statuses:
                            self.statuses[device_id].battery = bat
                        if device_id in self.devices:
                            self.devices[device_id].battery = bat
            except Exception as err:
                _LOGGER.debug("BLE read_device_info failed for %s: %s", device_id, err)

            # Fetch registered users for friendly names if not cached
            if device_id not in self.user_cache:
                try:
                    users = await transport.query_users()
                    cache = {}
                    for u in users:
                        uid = u.get("user_id")
                        utype = u.get("user_type")
                        type_names = {
                            1: "Fingerprint",
                            2: "Password",
                            3: "Card",
                            6: "Temp Password",
                            12: "Face",
                        }
                        tname = type_names.get(utype, "User")
                        cache[uid] = f"{tname} {uid}"
                    self.user_cache[device_id] = cache
                except Exception as err:
                    _LOGGER.debug("BLE query_users failed for %s: %s", device_id, err)

            # Query unlock & alarm records
            records = await transport.query_records(record_type=1)
            _LOGGER.debug("BLE query_records returned %d records for %s", len(records), device_id)
            events: list[LockEvent] = []
            for r in records:
                ts = r.get("timestamp")
                dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts else None
                rtype = r.get("type", 1)
                model1 = r.get("model1", 0)
                uid = r.get("user_id", 0)
                user_name = self.user_cache.get(device_id, {}).get(
                    uid, f"User {uid}" if uid else None
                )

                if rtype == 1:  # Unlock
                    method_map = {
                        1: UnlockMethod.FINGER,
                        2: UnlockMethod.PASSWORD,
                        3: UnlockMethod.CARD,
                        4: UnlockMethod.REMOTE,
                        6: UnlockMethod.PASSWORD,
                        7: UnlockMethod.PASSWORD,
                        10: UnlockMethod.APP,
                        12: UnlockMethod.FACE,
                    }
                    method = method_map.get(model1, UnlockMethod.UNKNOWN)
                    method_str = {
                        1: "Fingerprint",
                        2: "Password",
                        3: "Card",
                        4: "Remote",
                        6: "Temp Password",
                        7: "Dynamic Password",
                        10: "Bluetooth App",
                        12: "Face",
                    }.get(model1, "Unlock")

                    desc = f"{user_name or 'User'} unlocked with {method_str}"
                    ev = LockEvent(
                        type=LockEventType.UNLOCKED,
                        device_id=device_id,
                        timestamp=dt,
                        method=method,
                        user=user_name,
                        user_id=str(uid) if uid else None,
                        description=desc,
                        raw=r,
                    )
                    events.append(ev)

                    now = datetime.now(timezone.utc)
                    if dt and dt <= now + timedelta(minutes=1) and (
                        not self.last_unlock_time.get(device_id)
                        or dt > self.last_unlock_time[device_id]
                    ):
                        self.last_unlock_time[device_id] = dt
                        self.last_unlock_user[device_id] = user_name or (
                            f"User {uid}" if uid else None
                        )
                        self.last_unlock_method[device_id] = method_str
                        # old records must not show the door as open now
                        if device_id in self.statuses and now - dt < timedelta(
                            seconds=RELOCK_SECONDS
                        ):
                            self.statuses[device_id].locked = False
                            self._call_later(
                                f"relock_{device_id}",
                                RELOCK_SECONDS,
                                lambda: self._set_locked(device_id),
                            )

                elif rtype in (8, 9, 10, 11, 12, 13, 14):  # Alarms
                    alarm_info = {
                        8: ("Password trial alarm (wrong PIN)", LockEventType.MALFUNCTION),
                        9: ("Card trial alarm (wrong card)", LockEventType.MALFUNCTION),
                        10: ("Fingerprint trial alarm (wrong fingerprint)", LockEventType.MALFUNCTION),
                        11: ("Low battery alarm", LockEventType.LOW_BATTERY),
                        12: ("Tamper / Anti-pry alarm", LockEventType.TAMPER),
                        13: ("Factory reset alarm", LockEventType.MALFUNCTION),
                        14: ("Door lock restarted", LockEventType.UNKNOWN),
                    }
                    msg, etype = alarm_info.get(rtype, ("Lock alarm", LockEventType.UNKNOWN))
                    self.last_alarm[device_id] = msg
                    ev = LockEvent(
                        type=etype,
                        device_id=device_id,
                        timestamp=dt,
                        description=msg,
                        raw=r,
                    )
                    events.append(ev)

            if events:
                self._process_new_events(device_id, events, only_newer=True)

            self._notify_entities()
            return [ev.to_dict() for ev in events]
        except Exception as err:
            _LOGGER.warning("BLE sync failed for %s: %s", device_id, err, exc_info=True)
            return []

