# Advisor contract

The shared shapes the page (`ui/`) and the service (`advisor/`) build against. Change them
here first. docs/DESIGN.md (Revision 1) says why; `advisor/contracts.py` holds the protocol and
snapshot shapes.

The placeholder table below is the starter template's; rename.py already replaced them.

## Placeholder names (rename.py replaces these, everywhere, exactly)

| Placeholder | Meaning | Rules for the new value |
|---|---|---|
| `starter.example` | plugin id (manifest `id`, `PLUGIN_ID`, UI `PLUGIN_ID`) | `^[a-z0-9][a-z0-9._-]*$` |
| `starter_example` | Python package (directory and imports) | a valid identifier, lowercase |
| `openhop-starter-example-plugin` | distribution name (pyproject `name`, wheel `openhop_starter_example_plugin-*.whl`) | PEP 508 name |
| `openhop-starter-example` | console script (manifest `runtime.entrypoint`) | `^[a-z0-9][a-z0-9-]*$` |
| `Starter Example` | display name (manifest `name`, page title) | free text, ≤ 40 chars |
| `zfouts/openhop-plugin-starter` | GitHub `owner/repo` | `owner/repo` |

Nothing else in the repo may contain these strings except where it means them.

## Layout

```
openhop-plugin.json        manifest (schema 1)
config.default.json        default config, also in the manifest's config.defaults
pyproject.toml             build, console script, data-files for ui/
advisor/                   the service: constants, contracts, main, service, manager, companion,
                           wire, collect, rules/, store, ledger
ui/                        index.html, icon.png, css/, js/, fonts/
tests/                     openhop_fake.py (plugin manager fake), fake_companion.py, test_*.py
scripts/                   set_version.py, catalogue_entry.py, check_wheel_ui.py, make_sbom.py
.github/workflows/         build-wheel.yml
docs/                      CONTRACT.md (this), DESIGN.md, GUIDE.md, CATALOGUE.md
```

## Runtime environment (given by openHop)

`OPENHOP_PLUGIN_ID`, `OPENHOP_PLUGIN_DATA` (the data dir; the process's working
directory). The plugin-manager socket is `<data>/../../../plugin-manager.sock`, or
`OPENHOP_PLUGIN_SOCKET` when set.

## Files in the data directory

| file | what | mode |
|---|---|---|
| `config.json` | written by the page (openHop's plugin settings API) | openHop's |
| `runtime.json`, `mailbox.json` | written by the service, atomically | 0600 |
| `state.json` | `{"schema": 1, "advisor_key", "review_starts", "last_start"}`: the companion key from the last session and the A12 limit clocks, so both survive a restart | 0600 |
| `revoke.json` | the revocation ledger (A2) | 0600 |
| `advisor.db` | review history, SQLite (A14) | 0600, dir 0700 |

## config.json

```json
{"schema_version": 1,
 "companion": {"name": "", "host": "127.0.0.1", "port": 0},
 "setup": {"retired": [], "remove_failed": []}}
```

The page owns this file; the service only reads `companion` (and `_cmd`).

- `companion.name`: the openHop companion identity's name (display only, cleaned, ≤ 32).
- `companion.host`: must be loopback (`127.0.0.1`, `::1`, `localhost`). Anything else is a
  problem, `runtime.companion.state` is `"error"`, and `prepare` / `review` are refused (A4).
- `companion.port`: integer 1-65535; 0 or missing means not set up (`state` `"unset"`).
- `setup`: the page's own bookkeeping; ignored by the service.
- Bad values fall back to the default with a problem. Unknown keys are kept and ignored.

## `_cmd` mailbox

`{"id": "c-<13-digit ms>-<1-16 [a-z0-9]>", "action": "...", "args": {...}}`. Each id runs once
(processed ids are kept durably in `<data>/mailbox.json`, last 200). Ids older than 10
minutes or more than 2 minutes in the future are recorded as `{"ok": false, "error": "expired"}`.
Every action takes exactly the args listed: an unknown key is `"unknown args: <k>"`, a missing
one `"missing args: <k>"` (A15). The id is marked processed as soon as it is read; actions
that touch the companion, the database or the ledger run in the background and their result
appears in `mailbox.results[<id>]` when they finish (`{"ok": true, "result": {...}}` or
`{"ok": false, "error": "<shown to the user>"}`).

| action | args | result |
|---|---|---|
| `ping` | none | `{"pong": true, "pings": <total since start>}` |
| `prepare` | `pubkey` (64 lowercase hex), `name` (text ≤ 32, cleaned), `admin` (bool) | `{"ready": true, "pubkey", "name", "advisor_key"}` |
| `review` | `pubkey`, `window_s` ∈ {60, 300, 1800}, `role` ∈ {guest, read_only, read_write, admin}, `fw_level` (int 0-9999 or null) | `{"started": true, "review_id": "r-<13-digit ms>-<6 [a-z0-9]>"}` |
| `cancel` | none | `{"cancelled": bool}` |
| `history` | `pubkey` | `{"reviews": [{"review_id", "finished_at", "window_s", "role", "fw", "counts"}]}` (newest first, ≤ 20) |
| `report` | `review_id` | `{"report": <Report>}`; an error when unknown or over 256 KiB |
| `forget` | `pubkey` | `{"forgotten": n}`: that repeater's reviews and pins |
| `forget_all` | none | `{"forgotten": n}` |
| `revoke_retry` | none | `{"pending": [...]}` (the ledger when asked); starts a ledger retry in the background, at most one per 60 s |
| `ledger_dismiss` | `pubkey` (64 hex) | `{"pending": [...]}`; removes the entry without touching the mesh, for when the operator ran `setperm <advisor key> 0` on the repeater themselves |

`prepare` refuses when the companion isn't usable (A4), a review is running, or a limit is
reached (A12). It connects to the companion (no mesh traffic), makes sure the repeater is a
contact, disconnects, and remembers the pubkey as prepared. With `admin: true` the repeater
is added to the revocation ledger **before** the result is written, so before the page sends
the password (A2).

`review` refuses unless the pubkey was prepared in the last 10 minutes (A15), no review is
running, and the limits allow it: at most 6 review starts in the last hour, and 10 minutes
between starts for the same repeater (A12). `role` is advisory: it decides what is tried,
never what is allowed; a review with `role: "admin"` always ends with the self-revoke.

`forget` / `forget_all` refuse while a review of that repeater (any, for `forget_all`) runs.

### A review, as the service runs it

1. Pending ledger entries for other repeaters are retried first (at most 2 min).
2. One companion session (budget 45 mesh requests, 2 of them kept back for step 3): login,
   owner info, telemetry, neighbours, status, settings (admin only), status samples.
3. When the login was admin, the page said admin, or the repeater is on the ledger:
   `setperm <advisor key> 0`, then a blank login. Non-admin or refused → the ledger entry is
   cleared; still admin, or no reply → it stays, with `last_error` (A1, A2). This runs on
   done, cancel and failure; on a fresh connection when the session's was taken.
4. Rules → report, saved to `advisor.db` (also for a cancelled or failed review that read
   something), and shown in `runtime.review.report`.

The ledger is also retried 10 s after the service starts and on `revoke_retry`. A repeater
prepared in the last 10 minutes is never retried (its owner may be logging in).

## runtime.json (written atomically, at least every 5 s)

```json
{
  "version": "0.1.0",
  "updated_at": 1797030900.1,
  "problems": ["..."],
  "manager": {"reachable": true, "error": null, "state": "running", "checked_at": 1797030900.0},
  "mailbox": {"processed": ["..."], "results": {"<id>": {"ok": true, "result": {}}}},
  "advisor_key": "<64 hex>|null",
  "companion": {"state": "unset|idle|connecting|connected|error", "error": null,
                "name": "Advisor", "port": 5003},
  "ledger": {"pending": [{"pubkey", "name", "since", "last_error"}]},
  "pins": {"Hilltop": "<64 hex>"},
  "limits": {"reviews_last_hour": 0, "max_per_hour": 6, "next_allowed": {"<64 hex>": 1797031500.0}},
  "review": {"state": "idle|preparing|running|done|failed|cancelled", "review_id", "pubkey",
             "name", "step", "progress": 0.0, "started_at", "eta_s", "error",
             "report": {"review_id", "pubkey", "name", "finished_at", "findings",
                        "start_here", "summary",
                        "previous": {"review_id", "finished_at", "counts"} | null} | null}
}
```

- `manager` comes from the plugin manager's `status` op for this plugin's own id, every 30 s
  (state lowercased). `mailbox.results` keeps the last 50.
- `advisor_key`: the companion's public key from the last session (persisted in `state.json`).
- `companion.state`: `unset` (no port), `error` (non-loopback host, or the last connection
  failed; `error` says why), otherwise `idle`, `connecting` or `connected`.
- `limits.next_allowed`: per repeater, when the next review may start (epoch seconds).
- `review.step`: `queued`, `revoke`, `connect`, `contact`, `login`, `owner`, `telemetry`,
  `neighbours`, `status`, `ver`, `settings`, `samples`, `setperm`, `analyse`; `progress` 0-1;
  `eta_s` an estimate. `review.error` for `failed` is short text, e.g. "another client took
  the companion" (A4). Only the current report is kept here (A14); older ones via `report`.
