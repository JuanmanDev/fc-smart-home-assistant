"""Event entities: fire HA triggers for every lock/bell/alarm event.

The coordinator dedups events and calls the entity once per new one; events
from before the start are listed in `recent_events` but never triggered.
"""

from __future__ import annotations

from collections import deque

from homeassistant.components.event import EventEntity
from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .api.models import LockEvent
from .const import DOMAIN
from .coordinator import FcCoordinator


async def async_setup_entry(hass, entry, async_add_entities):
    coordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]
    entities = [
        FCEventEntity(coordinator, device_id)
        for device_id, device in coordinator.devices.items()
        if device.is_lock or device.is_doorbell
    ]
    async_add_entities(entities)


class FCEventEntity(CoordinatorEntity, EventEntity):
    """Trigger-capable event entity mirroring every access event."""

    _attr_has_entity_name = True
    _attr_name = "Events"
    # too large for the recorder (16 KB limit per state)
    _unrecorded_attributes = frozenset({"recent_events"})

    def __init__(self, coordinator: FcCoordinator, device_id: str) -> None:
        super().__init__(coordinator)
        self.device_id = device_id
        device = coordinator.devices[device_id]
        self._attr_unique_id = f"{device_id}_events"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, device_id)},
            name=device.name,
            manufacturer=device.manufacturer or "Fingerchip",
            model=device.model,
        )
        self._recent: deque = deque(maxlen=50)

    @property
    def event_types(self) -> list[str]:
        return [
            "unlocked",
            "locked",
            "door_open",
            "door_left_open",
            "tamper",
            "low_battery",
            "bell",
            "user_added",
            "user_removed",
            "malfunction",
            "unknown",
        ]

    @property
    def extra_state_attributes(self) -> dict:
        return {
            "recent_events": list(self._recent),
            "access_log_count": len(
                self.coordinator.access_log.get(self.device_id, ())
            ),
        }

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._recent.extend(
            list(self.coordinator.access_log.get(self.device_id, ()))[: self._recent.maxlen]
        )
        self.async_on_remove(
            self.coordinator.add_event_listener(self.device_id, self._handle_event)
        )

    @callback
    def _handle_event(self, ev: LockEvent) -> None:
        """Fire one trigger and write the state, so no event is skipped when
        several arrive in the same poll."""
        data = ev.to_dict()
        self._recent.appendleft(dict(data))
        # event_type is the entity's own attribute
        self._trigger_event(data.pop("event_type"), data)
        self.async_write_ha_state()
