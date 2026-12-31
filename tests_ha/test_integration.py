"""The integration inside a real Home Assistant core, with a fake cloud."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.exceptions import HomeAssistantError
from pytest_homeassistant_custom_component.common import async_capture_events

from custom_components.fc_smarthome.api.errors import (
    FcApiError,
    FcAuthError,
    FcConnectionError,
    FcLocalError,
)
from custom_components.fc_smarthome.const import DOMAIN, EVENT_FC_EVENT

from .conftest import DEVICE_ID, RAW_MAC, message

BELL = "binary_sensor.front_door_bell_ringing"
MAC = "AA:BB:CC:DD:EE:FF"


async def _setup(hass, entry) -> None:
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)


def _coordinator(hass, entry):
    return hass.data[DOMAIN][entry.entry_id]["coordinator"]


async def _poll(hass, entry) -> None:
    await _coordinator(hass, entry).async_refresh()
    await hass.async_block_till_done()


# ---------- setup, reload, errors ----------


async def test_setup_creates_entities(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert hass.states.get("lock.front_door").state == "locked"
    assert hass.states.get("sensor.front_door_battery").state == "77"
    assert hass.states.get("sensor.front_door_bluetooth_mac").state == MAC


async def test_first_setup_survives_the_history_backfill(hass, entry, cloud) -> None:
    """A backfill that outlasts setup updates the entry afterwards; that used
    to trigger a reload that failed and left the integration dead."""
    release = asyncio.Event()
    original = cloud.post

    async def _slow_full_history(path_key, payload):
        if path_key == "logs" and payload["fromTime"] == 0:
            await release.wait()
        return await original(path_key, payload)

    cloud.post = _slow_full_history
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert "history_backfilled" not in entry.data
    release.set()
    await hass.async_block_till_done(wait_background_tasks=True)

    assert entry.data["history_backfilled"] is True
    assert entry.state is ConfigEntryState.LOADED
    assert cloud.logins == 1
    assert hass.states.get("lock.front_door").state == "locked"


async def test_reload_and_unload(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.state is ConfigEntryState.LOADED
    assert await hass.config_entries.async_unload(entry.entry_id)
    assert entry.state is ConfigEntryState.NOT_LOADED
    assert entry.entry_id not in hass.data[DOMAIN]


async def test_token_renewal_does_not_reload(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    await hass.data[DOMAIN][entry.entry_id]["client"].login()
    await hass.async_block_till_done()
    assert cloud.logins == 2
    assert entry.data["tokens"]["access_token"] == "token-2"


async def test_changed_options_reload(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "poll_interval": 60}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert cloud.logins == 2
    assert _coordinator(hass, entry).update_interval.total_seconds() == 60


async def test_rejected_credentials_start_reauth(hass, entry, cloud) -> None:
    cloud.login_error = FcAuthError("bad")
    await _setup(hass, entry)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    (flow,) = hass.config_entries.flow.async_progress()
    assert flow["context"]["source"] == SOURCE_REAUTH

    form = await hass.config_entries.flow.async_configure(flow["flow_id"])
    assert form["description_placeholders"]["email"] == "user@example.com"
    cloud.login_error = None
    result = await hass.config_entries.flow.async_configure(
        flow["flow_id"], {"password": "new"}
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    assert result["reason"] == "reauth_successful"
    assert entry.data["password"] == "new"
    assert entry.state is ConfigEntryState.LOADED


@pytest.mark.parametrize("path", ["login", "devices"])
async def test_cloud_down_at_startup_retries(hass, entry, cloud, path) -> None:
    error = FcConnectionError("down")
    if path == "login":
        cloud.login_error = error
    else:
        cloud.errors[path] = error
    await _setup(hass, entry)
    assert entry.state is ConfigEntryState.SETUP_RETRY
    assert not hass.config_entries.flow.async_progress()


async def test_cloud_down_later_recovers(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    cloud.errors["devices"] = FcConnectionError("down")
    await _poll(hass, entry)
    assert hass.states.get("sensor.front_door_battery").state == "unavailable"
    # the lock stays usable: it can still open over Bluetooth
    assert hass.states.get("lock.front_door").state == "locked"
    cloud.errors.clear()
    await _poll(hass, entry)
    assert hass.states.get("sensor.front_door_battery").state == "77"


async def test_missing_status_is_unknown_not_invented(hass, entry, cloud) -> None:
    cloud.errors["device_detail"] = FcConnectionError("down")
    await _setup(hass, entry)
    assert hass.states.get("lock.front_door").state == "unknown"
    assert hass.states.get("sensor.front_door_battery").state == "unknown"


# ---------- events ----------


async def test_old_events_are_recorded_but_not_fired(hass, entry, cloud) -> None:
    cloud.logs = [
        message("lock.message.lock.bell", age=7200),
        message("lock.message.local.open", age=3600),
    ]
    fired = async_capture_events(hass, EVENT_FC_EVENT)
    await _setup(hass, entry)
    assert fired == []
    assert hass.states.get(BELL).state == "off"
    assert hass.states.get("event.front_door_events").state == "unknown"
    assert hass.states.get("sensor.front_door_last_unlock_user").state == "Alice"
    assert hass.states.get("sensor.front_door_doorbell_ring_count").state == "1"
    log = hass.states.get("sensor.front_door_last_event").attributes["access_log"]
    assert [e["event_type"] for e in log] == ["unlocked", "bell"]


async def test_new_events_fire_once_each_in_order(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    fired = async_capture_events(hass, EVENT_FC_EVENT)
    changes = async_capture_events(hass, EVENT_STATE_CHANGED)
    cloud.devices[0]["lockState"] = 0
    cloud.logs = [
        message("lock.message.lock.bell", age=5),
        message("lock.message.local.open", age=2, userName="Bob"),
        *cloud.logs,
    ]
    await _poll(hass, entry)
    await _poll(hass, entry)
    assert [e.data["event_type"] for e in fired] == ["bell", "unlocked"]
    states = [
        e.data["new_state"].attributes["event_type"]
        for e in changes
        if e.data["entity_id"] == "event.front_door_events"
    ]
    assert list(dict.fromkeys(states)) == ["bell", "unlocked"]
    assert hass.states.get("lock.front_door").state == "unlocked"
    assert hass.states.get("sensor.front_door_last_unlock_user").state == "Bob"


async def test_doorbell_turns_on_and_off_without_a_poll(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    coordinator = _coordinator(hass, entry)
    with patch("custom_components.fc_smarthome.coordinator.BELL_LATCH_SECONDS", -0.9):
        coordinator.trigger_doorbell(DEVICE_ID)
        assert hass.states.get(BELL).state == "on"
        with patch(
            "custom_components.fc_smarthome.binary_sensor.time.time",
            return_value=time.time() + 31,
        ):
            await asyncio.sleep(0.2)
            await hass.async_block_till_done()
    assert hass.states.get(BELL).state == "off"


# ---------- Bluetooth ----------


async def test_ble_callback_uses_the_address_format_of_home_assistant(
    hass, entry, cloud
) -> None:
    """The cloud sends AABBCCDDEEFF; HA only matches AA:BB:CC:DD:EE:FF."""
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "local_ble": True}
    )
    with patch(
        "homeassistant.components.bluetooth.async_register_callback",
        return_value=lambda: None,
    ) as register:
        await _setup(hass, entry)
    (_, callback, matcher, _), _ = register.call_args
    assert matcher["address"] == MAC
    assert cloud.devices[0]["mac"] == RAW_MAC
    manager = hass.data[DOMAIN][entry.entry_id]["ble"]
    assert manager.lock_ids[MAC] == cloud.devices[0]["deviceBindUserId"]

    ringing = b"AABBCCDDEEFF\x00\x01\x02\x00"
    for _ in range(3):
        callback(
            SimpleNamespace(
                rssi=-70,
                device=object(),
                time=time.monotonic(),
                manufacturer_data={0x0802: ringing},
            ),
            None,
        )
    await hass.async_block_till_done()
    assert hass.states.get("binary_sensor.front_door_bluetooth_in_range").state == "on"
    assert hass.states.get("sensor.front_door_signal").state == "-70"
    # a constantly set bit rings once
    assert hass.states.get("sensor.front_door_doorbell_ring_count").state == "1"


async def test_default_options_load(hass, entry, cloud) -> None:
    """Entries from the config flow have Bluetooth and LAN enabled."""
    hass.config_entries.async_update_entry(
        entry,
        options={"local_ble": True, "local_lan": True, "concurrent_unlock": True},
    )
    await _setup(hass, entry)
    assert entry.state is ConfigEntryState.LOADED


# ---------- unlock ----------


async def test_unlock_sends_a_single_cloud_command(hass, entry, cloud) -> None:
    """A failed BLE attempt used to open via cloud twice."""
    hass.config_entries.async_update_entry(
        entry, options={**entry.options, "local_ble": True}
    )
    await _setup(hass, entry)
    with patch(
        "custom_components.fc_smarthome.local.ble.FcBleManager.transport",
        side_effect=FcLocalError("out of range"),
    ) as transport:
        await hass.services.async_call(
            "lock", "unlock", {"entity_id": "lock.front_door"}, blocking=True
        )
    transport.assert_called_once_with(MAC)
    assert [p for p, _ in cloud.posts].count("remote_unlock") == 1


async def test_lock_never_sends_an_open_command(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    await hass.services.async_call(
        "lock", "lock", {"entity_id": "lock.front_door"}, blocking=True
    )
    assert "remote_unlock" not in [p for p, _ in cloud.posts]


# ---------- services ----------


async def test_user_services(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    device = {"device_id": DEVICE_ID, "user_id": "7"}
    await hass.services.async_call(DOMAIN, "delete_user", device, blocking=True)
    await hass.services.async_call(
        DOMAIN, "rename_user", {**device, "name": "Mom"}, blocking=True
    )
    sent = dict(cloud.posts)
    assert sent["users_delete"]["lockUserId"] == "7"
    assert sent["users_update"]["userName"] == "Mom"


async def test_deleting_a_user_does_not_replay_their_unlocks(hass, entry, cloud) -> None:
    cloud.users = [{"id": "7", "username": "Alice", "usertype": 1}]
    await _setup(hass, entry)
    assert hass.states.get("sensor.front_door_last_unlock_method").state == "finger"
    fired = async_capture_events(hass, EVENT_FC_EVENT)
    await hass.services.async_call(
        DOMAIN, "delete_user", {"device_id": DEVICE_ID, "user_id": "7"}, blocking=True
    )
    cloud.users = []
    await _poll(hass, entry)
    assert fired == []


@pytest.mark.parametrize(
    ("service", "data"),
    [
        ("add_user", {"name": "x", "user_type": "password", "password": "1234"}),
        ("enroll_fingerprint", {"name": "x"}),
    ],
)
async def test_unverified_services_explain_why(hass, entry, cloud, service, data) -> None:
    await _setup(hass, entry)
    with pytest.raises(HomeAssistantError, match="not supported yet"):
        await hass.services.async_call(
            DOMAIN, service, {"device_id": DEVICE_ID, **data}, blocking=True
        )


async def test_fetch_history_returns_entries(hass, entry, cloud) -> None:
    await _setup(hass, entry)
    fired = async_capture_events(hass, EVENT_FC_EVENT)
    cloud.logs = [*cloud.logs, message("lock.message.local.open", age=90000)]
    result = await hass.services.async_call(
        DOMAIN, "fetch_history", {"device_id": DEVICE_ID},
        blocking=True, return_response=True,
    )
    assert len(result["entries"]) == 2
    assert fired == []  # the extra entry is older than what was known


# ---------- flows ----------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (FcAuthError("x"), "invalid_auth"),
        (FcConnectionError("x"), "cannot_connect"),
        (FcApiError("x", code=503), "cannot_connect"),
        (FcApiError("x", code=672), "cannot_connect"),
        (FcApiError("x", code=607), "login_rejected"),
    ],
)
async def test_config_flow(hass, cloud, error, expected) -> None:
    user_input = {"email": "user@example.com", "password": "secret"}
    flow = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    cloud.login_error = error
    result = await hass.config_entries.flow.async_configure(flow["flow_id"], user_input)
    assert result["errors"] == {"base": expected}
    cloud.login_error = None
    result = await hass.config_entries.flow.async_configure(flow["flow_id"], user_input)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert result["type"] == "create_entry"
    assert result["result"].state is ConfigEntryState.LOADED


async def test_options_form_shows_the_active_defaults(hass, entry, cloud) -> None:
    hass.config_entries.async_update_entry(entry, options={"local_ble": False})
    await _setup(hass, entry)
    form = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(form["flow_id"], {})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert result["data"] == {
        "poll_interval": 30,
        "local_lan": True,
        "local_ble": False,
        "concurrent_unlock": False,
    }
