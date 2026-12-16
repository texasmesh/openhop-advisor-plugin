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
| `texasmesh/openhop-plugin-starter` | GitHub `owner/repo` | `owner/repo` |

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
docs/                      USING.md (user guide, on openbot.party), site.json, ATTRIBUTION.md,
                           CONTRACT.md (this), DESIGN.md, GUIDE.md (developer notes), CATALOGUE.md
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
| `state.json` | `{"schema": 1, "advisor_key", "review_starts", "last_start", "retry_mesh", "corescope_calls": {"review": [t], "test": [t]}, "corescope_instance": {"instance", "changed_at"}}`: the companion key from the last session, the A12 limit clocks, the times of the last hour's ledger-retry mesh requests and CoreScope calls (C6), and the CoreScope instance with when it last changed (C8), so all survive a restart | 0600 |
| `revoke.json` | the revocation ledger (A2, below) | 0600 |
| `advisor.db` | review history, SQLite (A14): report, snapshot and (Revision 3) the event log `{events, phases, learned, sources}` of each review | 0600, dir 0700 |

## config.json

```json
{"schema_version": 1,
 "companion": {"name": "", "host": "127.0.0.1", "port": 0},
 "setup": {"retired": [], "remove_failed": []},
 "context": {"meshlens": true, "corescope": {"enabled": false, "url": ""}}}
```

The page owns this file; the service only reads `companion`, `context` (and `_cmd`).

- `companion.name`: the openHop companion identity's name (display only, cleaned, ≤ 32).
- `companion.host`: must be loopback (`127.0.0.1`, `::1`, `localhost`). Anything else is a
  problem, `runtime.companion.state` is `"error"`, and `prepare` / `review` are refused (A4).
- `companion.port`: integer 1-65535; 0 or missing means not set up (`state` `"unset"`).
- `setup`: the page's own bookkeeping; ignored by the service.
- `context` (Revision 3; defaults `contracts.CONTEXT_DEFAULTS`, also when absent):
  - `meshlens`: bool. Read Mesh Lens's `runtime.json` from `<plugins>/meshlens/data/`, where
    `<plugins>` is the parent of Advisor's own plugin directory (never from config).
  - `corescope.enabled`: bool, off by default. `corescope.url`: `https://<host>` with an
    optional `:443` and `/` only (C1); stored as typed, used as its A-label host. Checked on
    every use (each review, each Test); an invalid URL while enabled is a problem, the
    review's CoreScope source is `invalid`, and nothing is sent.
  - A review takes these settings when it starts (C8); a change applies to the next one.
    Changing the instance or turning CoreScope off drops its client and cache, never the
    budgets: the hourly ones (C6) are shared by every instance and kept in `state.json`
    (`corescope_calls`, the last hour's stamps), so neither a change, a toggle nor a restart
    resets them. The per-review count (6) is per review.
- Bad values fall back to the default with a problem. Unknown keys are kept and ignored.

## `_cmd` mailbox

`{"id": "c-<13-digit ms>-<1-16 [a-z0-9]>", "action": "...", "args": {...}}`. Each id runs once
(processed ids are kept durably in `<data>/mailbox.json`, last 200). Ids older than 10
minutes or more than 2 minutes in the future are recorded as `{"ok": false, "error": "expired"}`.
Every action takes exactly the args listed: an unknown key is `"unknown args: <k>"`, a missing
one `"missing args: <k>"` (A15). The id is marked processed as soon as it is read; actions
that touch the companion, the database or the ledger run in the background and their result
appears in `mailbox.results[<id>]` when they finish (`{"ok": true, "result": {...}}` or
`{"ok": false, "error": "<shown to the user>"}`). A result over 256 KiB is replaced by
`{"ok": false, "error": "That result is too large to show."}`.

Results of `report` and `history` carry review data, so they don't accumulate: they also have
`"expires_at": <epoch s>` (120 s ahead), are dropped from runtime.json once expired, are never
written to mailbox.json, and are purged by `forget` (every result mentioning that pubkey) and
`forget_all` (every `report` / `history` result). The page reads them within seconds.

| action | args | result |
|---|---|---|
| `ping` | none | `{"pong": true, "pings": <total since start>}` |
| `prepare` | `pubkey` (64 lowercase hex), `name` (text ≤ 32, cleaned), `admin` (bool) | `{"ready": true, "pubkey", "name", "advisor_key"}` |
| `review` | `pubkey`, `window_s` ∈ {60, 300, 1800}, `role` ∈ {guest, read_only, read_write, admin}, `fw_level` (int 0-9999 or null) | `{"started": true, "review_id": "r-<13-digit ms>-<6 [a-z0-9]>"}` |
| `cancel` | none | `{"cancelled": bool}` |
| `history` | `pubkey` | `{"reviews": [{"review_id", "finished_at", "window_s", "role", "fw", "counts"}]}` (newest first, ≤ 20) |
| `report` | `review_id` | `{"report": <Report>}`; an error when unknown or over 256 KiB. The report also carries `events` (`{"events", "phases", "learned", "sources"}`, how the review ran, for History's replay) and `sources`, unless that would make it too large |
| `forget` | `pubkey` | `{"forgotten": n}`: that repeater's reviews and pins |
| `forget_all` | none | `{"forgotten": n}` |
| `revoke_retry` | none | `{"pending": [...]}` (the ledger when asked); starts a ledger retry in the background, at most one per 60 s; it ignores the per-entry backoff but not the hourly budget |
| `corescope_test` | none | `{"ok": true, "instance": "<A-label>", "nodes": int\|null}` or `{"ok": false, "error": "<category>"}` (a `contracts.CORESCOPE_ERRORS` category, e.g. `timeout`, `tls`, `budget`, `invalid_url`); refused while CoreScope is off. `GET /api/stats` on the saved instance, Test bucket: 1 per 10 s, 10 an hour |
| `ledger_dismiss` | `pubkey` (64 hex) | `{"pending": [...]}`; removes the entry without touching the mesh, for when the operator ran `setperm <advisor key> 0` on the repeater themselves. Refused while that repeater is under review or was prepared in the last 10 minutes (the page may be logging in to it) |

`prepare` refuses when the companion isn't usable (A4), a review is running, a limit is
reached (A12), or the ledger can't take the entry. It connects to the companion (no mesh
traffic), makes sure the repeater is a contact, disconnects, and **always** adds the repeater
to the revocation ledger with the companion's current key (whatever `admin` says: the page
may type the admin password for a "guest" review), **before** the result is written, so
before the page sends any password (A2). Refused, with a message, when the ledger file can't
be used, when it already holds 10 entries, or when the repeater is already tracked for a
different (or unknown, pre-Revision 2) Advisor key. `admin` is still validated; it no longer
changes what prepare does.

`review` refuses unless the pubkey was prepared in the last 10 minutes (A15), no review is
running, the ledger is usable, and the limits allow it: at most 6 review starts in the last
hour, and 10 minutes between starts for the same repeater (A12). `role` is advisory: it
decides what is tried, never what is allowed; a review with `role: "admin"` always ends with
the self-revoke.

Zero-hop exemption (0.0.4-beta): `prepare` reads the companion's stored route to the
repeater (a local read, before the contact is added and before the limits are checked). A
known direct route with no relays (`contracts.route_is_zero_hop`) skips the 10-minute wait
and the hourly cap for that prepare and for the `review` that follows it, but is held to a
cap of its own: at most 20 zero-hop review starts in the last hour
(`contracts.ZERO_HOP_REVIEWS_PER_HOUR`; a repeater with no stored path back to Advisor floods
its replies, so "local" is not guaranteed), refused with "Local reviews are limited to 20 an
hour (a repeater may flood its replies): try again in N min". The review's own companion
session reads the route again right after it adds the contact, before its first mesh request
(collect's `on_contact` hook): still zero-hop, and the review counts only against the
zero-hop cap (no `next_allowed` entry, not in `reviews_last_hour`). No longer zero-hop
(relayed, unknown or unreadable): the ordinary limits are checked then; if they allow it the
review is counted as any other, and if not it stops there, failed with "This repeater is no
longer a direct neighbour, and the review limit is reached: try again in N min", having sent
nothing and counted nothing (its ledger entry stays for the ledger's own check; only a
`role: "admin"` review still does its self-revoke at once). A session that never got as far
as the route read is counted as any other review. Zero-hop starts are kept in `state.json`
(`zero_hop_starts`) like the other review starts. One review at a time and the 45-request
budget always apply. Neither command has an argument for this: the page can't claim a
repeater is zero-hop, only the companion's route can.

`forget` / `forget_all` refuse while a review of that repeater (any, for `forget_all`) runs.
Both also delete the stored events of those reviews and clear the CoreScope cache.

### A review, as the service runs it

0. Context (Revision 3): Mesh Lens is read (a local file, in a thread) when on. CoreScope,
   when on, starts as its own task with a 20 s wall budget (`CORESCOPE_REVIEW_BUDGET_S`):
   it asks, in `CORESCOPE_REVIEW_ORDER`, until 6 calls (`CORESCOPE_PER_REVIEW`) or a budget
   refusal; the first answer being a 404 makes the source `not_found`, a failure
   `unreachable`. Nothing on the mesh ever waits for it (C5).
1. Due ledger entries for other repeaters are retried first (at most 2 min; a failure there
   never stops the review or its revoke).
2. One companion session (budget 45 mesh requests, 3 of them kept back for step 3): blank
   login, owner info, telemetry, neighbours, status, settings (admin only), status samples.
   If that first login answers "not admin", the page said guest, and no request to the
   repeater went unanswered in the 45 s before it (this run or the previous one), the ledger
   entry is cleared right there (compare-and-clear against the `since` read at the start).
3. When the login was admin or the page said admin: `setperm <advisor key> 0`, then the
   confirm check. Otherwise, when the entry is still on the ledger: the confirm check first,
   and setperm + a second check only if it answers admin. This runs on done, cancel and
   failure; on a fresh connection when the session's was taken (A1, A2).
   Fix 6 / C12: the setperm reply clears the entry at once (compare-and-clear, no check
   needed) only when its text is exactly `OK`, its timestamp is no earlier than the
   `server_time` of this session's own login to that repeater, and the entry's
   `advisor_key` is the session's key. Any other reply goes on to the check. No reply: the
   setperm is sent once more (if the session can still afford it and the check), then the
   check.
4. Only then does the review wait for CoreScope, for what is left of its 20 s; still running
   → cancelled, source `unreachable` (`timeout`).
5. Rules (on the snapshot plus `context`) → report, saved to `advisor.db` with the event log
   (also for a cancelled or failed review that read something), and shown in
   `runtime.review.report`.

### The revocation ledger (A2, Revision 2)

`revoke.json`: `{"schema": 1, "pending": [entry, ...]}`, at most 10 entries. An entry:

```json
{"pubkey": "<64 hex>", "name": "Hilltop", "since": 1797030900.1,
 "advisor_key": "<64 hex>|null", "status": "pending|still_admin|unconfirmed|key_changed",
 "last_error": "text|null", "last_try": 1797031000.0, "next_try": 1797031060.0, "tries": 1}
```

- `advisor_key`: the companion key that may be admin there; `null` for an entry written before
  Revision 2. `since`: the latest prepare (or admin login) that tracked it; a check that read
  an older `since` can't clear it. Times are epoch seconds; `last_try` / `next_try` null
  until the first failed check.
- `status`: `pending` (not checked yet, or a check couldn't run); `still_admin` (the check
  answered admin after setperm); `unconfirmed` (no answer to the check, `last_error` "No
  answer to the check. If this repeater has a guest password, Advisor can't confirm; remove
  it yourself."); `key_changed` (the entry's `advisor_key` isn't the companion's current key:
  no login is ever sent for it, `last_error` "Advisor's key changed since this review; remove
  the old key by hand").
- **The confirm check** is a blank login from the entry's own key, sent only when no request
  to that repeater went unanswered (timed out, LOGIN_FAIL, cancelled, connection lost) in the
  previous 45 s, in this session or an earlier one, counting service start as one; and at
  least 10 s after a setperm. It clears the entry only when it answers "not admin". A
  LOGIN_FAIL or no answer never clears (the firmware never answers a refused login; openHop
  makes a LOGIN_FAIL out of some other late reply). Only `ledger_dismiss` removes an entry
  otherwise.
- **Retries** (blank check; if admin: setperm, 10 s, check): 10 s after start, then whenever
  an entry is due (checked every 30 s while nothing else uses the companion), before each
  review, and on `revoke_retry`. Per entry, `next_try` backs off 60 s, then ×4 after each
  failed check, capped at 6 h (`revoke_retry` ignores it). All retries together send at most
  20 mesh requests an hour; an entry starts only if 3 are left, and when they run out the pass
  stops with a problem in runtime.json. A repeater prepared in the last 10 minutes or under
  review is never retried, checked again after the companion lock is taken.
- A file that can't be read or doesn't validate is left untouched and reported as a problem;
  `prepare` and `review` are refused until it is fixed (fail closed).
- **Shutdown**: a revoke or check interrupted by shutdown (openHop gives 5 s; the service
  waits 0.5 s) is not finished: nothing waits for quiet or for the setperm delay once
  stopping. The entry stays, and the retry at the next start takes it up.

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
  "ledger": {"pending": [{"pubkey", "name", "since", "advisor_key", "status", "last_error",
                          "last_try", "next_try", "tries"}]},
  "pins": {"Hilltop": "<64 hex>"},
  "limits": {"reviews_last_hour": 0, "max_per_hour": 6,
             "zero_hop_reviews_last_hour": 0, "zero_hop_max_per_hour": 20,
             "next_allowed": {"<64 hex>": 1797031500.0}, "zero_hop": {"<64 hex>": true}},
  "review": {"state": "idle|preparing|running|done|failed|cancelled", "review_id", "pubkey",
             "name", "step", "progress": 0.0, "started_at", "eta_s", "error",
             "role": "guest|read_only|read_write|admin|null", "window_s": 300,
             "mesh_requests": 0,
             "sources": {"meshlens": SourceStatus, "corescope": SourceStatus} | null,
             "events": [Event], "phases": {phase: {"state", "result", "reason"}} | null,
             "learned": {topic: [LearnedItem]},
             "report": {"review_id", "pubkey", "name", "finished_at", "findings",
                        "start_here", "summary",
                        "previous": {"review_id", "finished_at", "counts"} | null} | null},
  "context_status": {"meshlens": SourceStatus | null,
                     "corescope": {"state": "off|configured|invalid", "instance": "<A-label>|null",
                                   "changed_at": "<epoch seconds>|null"}}
}
```

- `manager` comes from the plugin manager's `status` op for this plugin's own id, every 30 s
  (state lowercased). `mailbox.results` keeps the last 50 (`report` / `history` ones only
  until their `expires_at`).
- `ledger.pending`: the full ledger entries (above).
- `advisor_key`: the companion's public key from the last session (persisted in `state.json`).
- `companion.state`: `unset` (no port), `error` (non-loopback host, or the last connection
  failed; `error` says why), otherwise `idle`, `connecting` or `connected`.
- `limits.next_allowed`: per repeater, when the next review may start (epoch seconds).
- `limits.zero_hop_reviews_last_hour` / `limits.zero_hop_max_per_hour`: zero-hop review
  starts in the last hour and their cap (20); they are not in `reviews_last_hour`.
- `limits.zero_hop`: repeaters whose route the service read as zero-hop (at `prepare`, at a
  review's start, or after a review's session, so a direct neighbour whose route was learned
  at its first login shows up), always `true`, for 10 minutes or the window of the review
  that read it if longer; a relayed or unknown route removes the entry, a failed read after a
  review leaves it as it was. The page may say "local (0 hop): no wait" for them; all of
  `limits` is a hint for the page, and the service decides from its own read, never from the
  page.
- `review.step`: `queued`, `revoke`, `connect`, `contact`, `login`, `owner`, `telemetry`,
  `neighbours`, `status`, `ver`, `settings`, `samples`, `setperm`, `analyse`; `progress` 0-1;
  `eta_s` an estimate. `review.error` for `failed` is short text, e.g. "another client took
  the companion" (A4). Only the current report is kept here (A14); older ones via `report`.
- Revision 3, the live view. `Event`, `LearnedItem` and `SourceStatus` are the TypedDicts in
  `advisor/contracts.py` (Revision 3 block); phases are `contracts.PHASES` in that order,
  each `todo|running|done|skipped` with a one-line `result` (done) or `reason` (skipped);
  sources, event states and topics are `SOURCES`, `EVENT_STATES`, `TOPICS`, CoreScope source
  states `SOURCE_STATES`. At most `MAX_EVENTS` events; text capped per contracts; keys in
  `request`/`reply` shortened to 6 hex + "…"; titles, whys, takeaways and learned `text` are
  Advisor's own templates (`collect.STEP_TEXT`) with numbers it formatted: remote text only
  ever in `remote`. CoreScope events carry `instance`.
  - `role`: the page's requested role until Advisor's own blank login answers, then the
    role it answered with. `mesh_requests`: requests this review sent (budget 45).
  - `sources` starts as `off` for both; Mesh Lens is set once read; CoreScope reads `used`
    with detail `asking` while its task runs, and gets its final state (`used`,
    `not_found`, `unreachable` with the error category as `detail`) only when it finishes
    or its budget runs out. Phase `history` is skipped at the start only when CoreScope is
    off or invalid.
  - CoreScope retries (0.0.4-beta): a lookup that fails with a category in
    `CORESCOPE_RETRYABLE` (`timeout`, `connect`, `server_error`) is asked again up to
    `CORESCOPE_RETRIES` (2) times, after 0.5 s then 1 s, only while the 20 s wall budget
    leaves room for the wait plus a whole call (8 s) and the call budgets allow one more
    (every attempt is charged). The failed attempt's event ends `retrying` with reply
    `no answer (<category>), retrying in <n> s`; each retry is a new event whose title ends
    ` (retry n of 2)`. When the retries are used up, `connect` stops all CoreScope lookups
    for the review; `timeout` and `server_error` move on to the next lookup. `tls`,
    `not_public` and `invalid_url` are never retried and stop the lookups.
  - CoreScope wording: an answer with nothing in it (no observers, no history, a 404 after
    the first answer) is `answered` with reply `nothing on record` and a neutral takeaway
    ("CoreScope has no noise history for it (it doesn't report as an observer)"); a lookup
    not asked because the call budget is spent is `skipped` with no takeaway and reply
    `not needed` if the review asked at least one lookup and every one was answered (no
    failed attempt, retried or not), else `call budget used up` (neutral, not a failure). The analytics answer is summarised per observer ("heard by 2 observers,
    median +9 dB, 6039 packets", no observer names) on the `links` board, plus a signal
    trend sentence only when CoreScope has one.
  - The learned board's items are `provisional` while the review runs; when it ends they
    are final (the report then takes over the same topics).
  - While a review runs, runtime.json is rewritten at most once a second (a change within
    that second is written when it ends).
- `context_status` (the Settings card): Mesh Lens's state, re-read every 60 s and when the
  setting changes, without any target (`off` when turned off); CoreScope `off`,
  `configured` (with its A-label `instance`) or `invalid`. `changed_at` (C8): when the
  service last saw the configured instance change or CoreScope turned on (kept in
  `state.json` as `corescope_instance`, so a restart keeps it); `null` unless `configured`.
  The card shows it as "Server set <relative time> (<local date and time>)".
