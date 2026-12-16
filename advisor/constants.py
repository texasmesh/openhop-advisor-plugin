"""Names, limits and timings of the service. See docs/CONTRACT.md. Mesh and protocol limits
(the A12 budget, per-hour and per-target limits, PREPARE_VALID_S) live in contracts.py."""

import re

PLUGIN_ID = "advisor"          # must equal openhop-plugin.json "id"
DISPLAY_NAME = "Advisor"

CONFIG_POLL_S = 2.0
RUNTIME_HEARTBEAT_S = 5.0
MANAGER_EVERY_S = 30.0
CMD_MAX_AGE_S, CMD_MAX_FUTURE_S = 600.0, 120.0
MAILBOX_RESULTS_KEPT, MAILBOX_PROCESSED_KEPT = 50, 200
CMD_ID_RE = re.compile(r"^c-([0-9]{13})-[a-z0-9]{1,16}$")

# Files in the data directory.
DB_FILE, LEDGER_FILE, STATE_FILE = "advisor.db", "revoke.json", "state.json"

# The companion (A4, A12).
REPLY_TIMEOUT_S = 15.0          # one mesh reply (status, CLI, binary)
REVOKE_RESERVE = 3              # of the review budget, kept back for login, setperm, login
REVOKE_BUDGET = 3               # a fresh session for a revocation (login, setperm, login)
PREPARE_LOCK_WAIT_S = 60.0      # prepare waits this long for a ledger retry to finish

# The revocation ledger (A2).
LEDGER_START_DELAY_S = 10.0     # first retry after the service starts
REVOKE_RETRY_MIN_S = 60.0       # `_cmd revoke_retry` starts at most one retry this often
PRE_REVIEW_RETRY_MAX_S = 120.0  # a review waits at most this long for the ledger retry
LEDGER_MAX = 10                 # entries; a new one beyond this is refused, never evicts
LEDGER_TICK_S = 30.0            # how often the service looks for entries due a retry
# A blank login is trusted to say "not admin" only when no request to that repeater went
# unanswered in the CONFIRM_QUIET_S before it: openHop reads a late reply from the target as
# the login's answer (Revision 2). The check runs CONFIRM_DELAY_S after setperm at the
# earliest (the firmware saves the ACL to flash 5 s after the change).
CONFIRM_QUIET_S = 45.0
CONFIRM_DELAY_S = 10.0
RETRY_BACKOFF_FIRST_S = 60.0    # per entry: 60 s, then x4 after each failure, capped
RETRY_BACKOFF_FACTOR = 4.0
RETRY_BACKOFF_MAX_S = 6 * 3600.0
RETRY_MESH_PER_HOUR = 20        # mesh requests across all ledger retries, per hour

# History and reports (A14).
HISTORY_MAX = 20
REPORT_MAX_BYTES = 256 * 1024   # also the cap on any single mailbox result
RESULT_TTL_S = 120.0            # `report` / `history` results: kept in runtime.json this long
REVIEW_ERROR_MAX = 200
SHUTDOWN_GRACE_S = 0.5          # run() waits this long for tasks after stop()

# The live review view and context sources (Revision 3).
REVIEW_WRITE_MIN_S = 1.0        # runtime.json rewrites during a review, at most this often
CONTEXT_STATUS_EVERY_S = 60.0   # Mesh Lens's status for the Settings card
