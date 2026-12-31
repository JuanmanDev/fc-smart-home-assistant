"""Shared constants usable by both the CLI and the HA integration.

Kept independent of Home Assistant so `fcctl` can import it standalone.
The HA component re-exports these from its own const.py.
"""

DOMAIN = "fc_smarthome"

PLATFORMS = ["lock", "sensor", "binary_sensor", "switch", "button", "event"]

CONF_EMAIL = "email"
CONF_PASSWORD = "password"
CONF_TOKEN = "token"
CONF_FAMILY_ID = "family_id"
CONF_REGION = "region"
CONF_POLL_INTERVAL = "poll_interval"
CONF_LOCAL_BLE = "local_ble"
CONF_LOCAL_LAN = "local_lan"
CONF_ENDPOINTS_FILE = "endpoints_file"
CONF_SECURE_DATA = "secure_data"
CONF_PRIVATE_KEY = "private_key"
CONF_COUNTRY_CODE = "country_code"
CONF_CONCURRENT_UNLOCK = "concurrent_unlock"

# Values used when an entry has no explicit option (shown in the options form)
DEFAULT_LOCAL_BLE = True
DEFAULT_LOCAL_LAN = True
DEFAULT_CONCURRENT_UNLOCK = False


DEFAULT_POLL_INTERVAL = 30

# Default protocol secrets extracted from the vendor app for cloud session negotiation.
# Built-in fallback so HACS installations work out of the box without manual file placement.
# Users can override them via env vars (FC_SECURE_DATA / FC_PRIVATE_KEY_B64) or files on disk.
DEFAULT_SECURE_DATA = (
    "secureData=r4DEIGJ7yforf2HWvSqYWtQtuH0sn5l%2B%2BuwpJYLU8yfm%2ByR0SH9XcBUJ8hFpihD%2B"
    "gpTiRPugCevI95R1%2FS5WbZjPBWSS%2BB42U0226%2FYIPE5mo9BdElrtIXaG63D%2FugCn4zbqu4Gh1c"
    "QJ9sBQ0VEOGRlyYLRCc9iI3KwIDuPd9wc%3D"
)

DEFAULT_PRIVATE_KEY_B64 = (
    "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAKWaSP8+8NjqdFfX/zFY3S7MP5N6nbd/KSRM"
    "7jz4ZdQXiXkrlq1q9RHyPkKviFO/vBqrkC4DdFOYOORUb+qbtrLxFmvVC2dBO9e+VQSFxYdmlEscZkYWvFwc"
    "pUCH58eOMm3qJas1JWNGHxdb8TD+dh7qAZFIgqoLGdmowyO6nCMrAgMBAAECgYARzeKnPpcaWyqi/x/6qDkv"
    "fNog+v/V6J/9vR+oAnTANr+a/Wq3vlYW1dqHxON9TZHltChOKiTpj+Yd9k4KBS/BJQHATNv7BgODUxzo1YI9"
    "9BvHS1i1bWed0P0l/W1rpjGy5cvTYoFN5qfBOfenAFybw9fiJmv4I8EmM60UhNe2YQJBANicgdIiZJOG89Od"
    "LhczTSPApw97YCEPUkIYNM1TeBFV4skjoO20vT7mBzGO69VtMoVIiAUpD21FgXMhhH52hUkCQQDDt0TSJDyq"
    "asuyUkDfFzmFixHhLETbQq9Ka6goCOY1rFOhhtRZb53RiSUH1f2oNqAUE7kHiscroBmKv6AusgjTAkBlM4Hn"
    "xk/NKUDjvkzZZAuHR6wFrLO13m2lGaAZygSPvNuu86ltRYMhTuFPgyGl3lW7Na7vEkb124JmYuN/HiqZAkEA"
    "jAwogvbLMmcZO5EAOqMz1gudz7MN0pf1NxuySHOVx/J4Ja2FZjoohDfO97x4tlXgVn2GeY8k1mLJ5C8bQE7F"
    "YQJATBq2/hjOqYlzWsqYtvabIAk3wNS+jKYmee9ERf61zRXK+jSvA2y7ux+CTYlCErzXdfwsb5LrvGdsqo/+"
    "C3zGNQ=="
)

ATTR_DEVICE_ID = "device_id"
ATTR_METHOD = "method"
ATTR_USER = "user"
ATTR_USER_ID = "user_id"
ATTR_REMOTE = "remote"
ATTR_BATTERY = "battery"
ATTR_TIMESTAMP = "timestamp"
ATTR_EVENT_TYPE = "event_type"
ATTR_LAST_EVENT = "last_event"

EVENT_FC_EVENT = "fc_smarthome_event"
EVENT_FC_CARD = "fc_smarthome_card"

SERVICE_ADD_USER = "add_user"
SERVICE_DELETE_USER = "delete_user"
SERVICE_RENAME_USER = "rename_user"
SERVICE_ENROLL_FINGERPRINT = "enroll_fingerprint"
SERVICE_FETCH_HISTORY = "fetch_history"
SERVICE_IMPORT_HISTORY = "import_history"
SERVICE_RING_BELL = "ring_bell"
SERVICE_BEEP = "locate_device"
SERVICE_SET_CHILD_LOCK = "set_child_lock"
SERVICE_BLE_UNLOCK = "ble_unlock"
SERVICE_BLE_PROBE = "ble_probe"

# devStatus bitmask decode. Hypothesis derived from sibling Alibaba-Cloud-style
# lock firmware; bit assignments must be confirmed via tools/HARVEST.md captures.
DEVICE_STATUS_MASKS = {
    "locked": 0x0004,
    "motor_moving": 0x0001,
    "door_open": 0x0008,
    "door_open_long": 0x0010,
    "tamper": 0x0020,
    "low_battery": 0x0040,
    "child_lock": 0x0080,
    "motor_error": 0x0100,
    "latch_open": 0x0200,
}

USER_TYPE_INT_MAP = {
    0: "password",
    1: "finger",
    2: "card",
    3: "nfc",
    4: "remote",
    5: "key",
    6: "face",
    7: "temp",
}

UNLOCK_METHOD_LABELS = {
    0: "password",
    1: "finger",
    2: "card",
    3: "nfc",
    4: "remote",
    5: "key",
    6: "face",
    9: "app",
}
