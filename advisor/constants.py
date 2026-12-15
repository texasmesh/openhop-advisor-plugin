"""Names and limits. See docs/CONTRACT.md."""

import re

PLUGIN_ID = "advisor"          # must equal openhop-plugin.json "id"
DISPLAY_NAME = "Advisor"

DEFAULT_GREETING = "Hello from Advisor"
GREETING_MAX = 80
STATUS_EVERY_S_DEFAULT, STATUS_EVERY_S_RANGE = 30, (10, 3600)

CONFIG_POLL_S = 2.0
RUNTIME_HEARTBEAT_S = 5.0
CMD_MAX_AGE_S, CMD_MAX_FUTURE_S = 600.0, 120.0
MAILBOX_RESULTS_KEPT, MAILBOX_PROCESSED_KEPT = 50, 200
CMD_ID_RE = re.compile(r"^c-([0-9]{13})-[a-z0-9]{1,16}$")
