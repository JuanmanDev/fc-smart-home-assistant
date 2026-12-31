"""Fixtures running the integration inside a real Home Assistant core."""

from __future__ import annotations

import time
from unittest.mock import patch

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.fc_smarthome.api.client import FcClient
from custom_components.fc_smarthome.const import DOMAIN

DEVICE_ID = "abcdef0123456789abcdef0123456789"
RAW_MAC = "AABBCCDDEEFF"


def raw_device(**overrides) -> dict:
    """Device payload shaped like /v2/device/getDevice."""
    return {
        "deviceuuid": DEVICE_ID,
        "name": "Front door",
        "deviceCategory": {
            "model": "L5",
            "productModel": "SMART_LOCK",
            "lowbattery": 10,
        },
        "battery": 77,
        "mac": RAW_MAC,
        "deviceBindUserId": "0123456789abcdef0123456789abcdef",
        "lockState": 1,
        "doorState": 0,
        "enableWifi": True,
        "firmwareversion": "1.2.3",
        **overrides,
    }


def message(key: str, age: float = 3600, **overrides) -> dict:
    """History entry shaped like /v2/lock/getLockMessageList/v2."""
    ts = int((time.time() - age) * 1000)
    return {
        "id": f"msg-{key}-{ts}",
        "messageKey": key,
        "message": key,
        "messageTime": ts,
        "userName": "Alice",
        **overrides,
    }


class FakeCloud:
    """Vendor cloud stand-in, plugged in below FcClient's own parsing."""

    def __init__(self) -> None:
        self.devices = [raw_device()]
        self.logs: list[dict] = [message("lock.message.local.open")]
        self.users: list[dict] = []
        self.logins = 0
        self.posts: list[tuple[str, dict]] = []
        self.login_error: Exception | None = None
        self.errors: dict[str, Exception] = {}

    async def login(self, client: FcClient):
        self.logins += 1
        if self.login_error:
            raise self.login_error
        client._session_key = b"0" * 16
        return client._store_login(
            {"data": {"token": f"token-{self.logins}", "familyId": "1", "id": "9"}}
        )

    async def post(self, path_key: str, payload: dict | None):
        self.posts.append((path_key, payload or {}))
        if path_key in self.errors:
            raise self.errors[path_key]
        if path_key == "devices":
            return {"result": 1, "data": self.devices}
        if path_key == "device_detail":
            return {"result": 1, "data": dict(self.devices[0])}
        if path_key == "users" and payload["userType"] == "1":
            return {"result": 1, "data": self.users}
        if path_key == "logs":
            return {"result": 1, "data": self.logs}
        return {"result": 1, "data": []}


@pytest.fixture(autouse=True)
def _custom_integrations(enable_custom_integrations):
    """Let HA load custom_components/."""


@pytest.fixture
def cloud():
    fake = FakeCloud()

    async def _login(self):
        return await fake.login(self)

    async def _post(self, path_key, payload=None, auth=True):
        return await fake.post(path_key, payload)

    with (
        patch.object(FcClient, "login", _login),
        patch.object(FcClient, "_post", _post),
        # real multicast discovery; tests must not touch the network
        patch(
            "custom_components.fc_smarthome.local.lan.discover_lan_devices",
            return_value=[],
        ),
    ):
        yield fake


@pytest.fixture
def entry(hass) -> MockConfigEntry:
    config_entry = MockConfigEntry(
        domain=DOMAIN,
        title="user@example.com",
        unique_id="user@example.com",
        data={"email": "user@example.com", "password": "secret", "region": "us"},
        options={"local_ble": False, "local_lan": False, "poll_interval": 30},
    )
    config_entry.add_to_hass(hass)
    return config_entry
