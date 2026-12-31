"""Battery history import into a real recorder."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from homeassistant.components.recorder.statistics import statistics_during_period
from pytest_homeassistant_custom_component.components.recorder.common import (
    async_wait_recording_done,
)

from .conftest import DEVICE_ID, message


@pytest.fixture(autouse=True)
def _custom_integrations(recorder_mock, enable_custom_integrations):
    """The recorder must be set up before hass."""


async def test_backfill_imports_battery_statistics(
    recorder_mock, hass, entry, cloud, caplog
) -> None:
    cloud.logs = [
        message("lock.message.battery.change", age=7200, message="Battery 81%"),
        message("lock.message.battery.change", age=90000, message="Battery 85%"),
    ]
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)

    statistic_id = f"fc_smarthome:{DEVICE_ID[:8]}_battery"
    stats = await recorder_mock.async_add_executor_job(
        statistics_during_period,
        hass,
        datetime.now(timezone.utc) - timedelta(days=3),
        None,
        {statistic_id},
        "hour",
        None,
        {"mean"},
    )
    assert [row["mean"] for row in stats[statistic_id]] == [85, 81]
    assert "battery statistics" not in caplog.text
    assert "calling async_add_external_statistics" not in caplog.text
