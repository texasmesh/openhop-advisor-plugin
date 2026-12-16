# Advisor: design (draft for threat model)

Advisor reviews a MeshCore repeater **you operate**, over the mesh, and tells you what to
change. You pick a repeater that openHop has heard, type its password, and Advisor logs in
through its own companion. It reads the repeater's status, neighbours, telemetry, owner info
and (with admin) its settings, samples status over a window, and turns the snapshot into
findings with copyable CLI commands.

Owner decisions (2026-12-15):
- Remote MeshCore repeaters only; never the local openHop node.
- No CoreScope or other outside data source. Advisor talks only to openHop and the mesh.
- **Read-only.** Advisor never changes the remote repeater. Findings show commands for the
  operator to run themselves.
- The password is **never stored** and never passes through the plugin.
- Advisor has its **own companion** (like OpenBot), so it can send binary requests
  (neighbours, owner info), which openHop's REST API cannot.
- Every rule is grounded in MeshCore firmware source (MIT), checked at repeater-v1.19.0.
  Thresholds that are judgement rather than firmware fact are labelled `heuristic` in code and
  on the page. No code or data from meshcore.nexus/tuner is copied (it has no licence); its
  rule ideas were fact-checked against the firmware and re-derived.

## Architecture

```
page (ui/)  ──REST, your openHop sign-in──▶ openHop  (identities, companion login, heard adverts)
   │  _cmd in config.json                     ▲
   ▼                                          │ TCP 127.0.0.1:<port> (companion frame protocol)
service (advisor/) ───────────────────────────┘
   companion.py  frame client (copied from OpenBot, trimmed, + binary requests)
   wire.py       parsers: login push, status struct, neighbours, owner info, LPP, CLI replies
   collect.py    one review session → snapshot (dict)
   rules/        pure functions snapshot → findings
   store.py      SQLite history of snapshots + findings
   service.py    starter mailbox/runtime loop, review orchestration
```

### Setup (once)
**Connect** on the page creates a companion named `Advisor` via `POST /api/create_identity`
(`type: companion`, `bind_address: 127.0.0.1`, a free port 5001-5099 not used by any listed
companion or a retired port), exactly as OpenBot does, including **Rotate key**, **Remove**,
retired-port tracking and the "restart required" message. The page saves
`companion.{name, host, port}` into config. The companion never sends adverts (Advisor never
issues `CMD_SEND_SELF_ADVERT`).

### A review
1. **Pick.** The page lists repeaters from `GET /api/adverts_by_contact_type?contact_type=Repeater&hours=168`
   (name, pubkey, last_seen, snr, zero_hop), with a filter box and a "paste public key" field.
2. **Prepare.** Page sends `_cmd prepare {pubkey}`. The service connects to its companion and
   ensures the repeater is a contact (`CMD_GET_CONTACT_BY_KEY`, else `CMD_ADD_UPDATE_CONTACT`
   with the advert's name, `out_path_len = 0xFF` = flood). Result `{ready: true}`.
3. **Log in.** The page sends the password **directly to openHop**:
   `POST /api/companion/login {companion_name, pub_key, password}`. It shares the same bridge
   as the frame server (openHop `main.py:1012-1014`), so the remote repeater now lists
   Advisor's companion key in its ACL. The page keeps `is_admin`, `acl_permissions & 3`,
   `firmware_ver_level` and discards the password field.
4. **Review.** Page sends `_cmd review {pubkey, window_s, role, fw_level}`. The service runs
   `collect` (below) as a background task, publishing progress in runtime.json.
5. **Analyse.** Rules run on the snapshot. The report (findings + snapshot summary) is written
   to runtime.json `review.report` and stored in SQLite. The companion connection closes.

### collect (one session, one companion connection)
In order, each step independent (a failure records `missing: <step>` and continues):
1. `APP_START`, `DEVICE_QUERY [22][3]` (enables V3 message frames), `SELF_INFO` → our radio
   (freq, bw, sf, cr), used as "the mesh's radio".
2. Owner info: binary request type 7 → `firmware_version, node_name, owner_info`.
3. Telemetry: `CMD_SEND_TELEMETRY_REQ` (remote form) → LPP; channel 1 voltage (type 116),
   MCU temperature (type 103).
4. Neighbours: binary request type 6, version 0, prefix length 6, order 2 (strongest first),
   11 per page, pages until `results_count == 0` or offset ≥ total, at most 5 pages (55).
5. Status sample #1: `CMD_SEND_STATUS_REQ` → raw struct.
6. If role is admin: settings via CLI (`CMD_SEND_TXT_MSG`, txt_type 1), one command at a time,
   each waiting for its `CONTACT_MSG_RECV_V3` reply (timeout 15 s, one retry), version-gated:

   | command | parse | since |
   |---|---|---|
   | `get radio` | `> f,bw,sf,cr` | all |
   | `get tx` | int dBm | all |
   | `get repeat` | on/off | all |
   | `get txdelay`, `get direct.txdelay`, `get rxdelay`, `get af` | float | all |
   | `get int.thresh` | int | 1.7.0 |
   | `get agc.reset.interval` | int s | 1.7.1 |
   | `get multi.acks` | int | 1.7.4 |
   | `get flood.max` | int | 1.3.0 |
   | `get flood.advert.interval` | int h | 1.4.1 |
   | `get advert.interval` | int min | all |
   | `get loop.detect`, `get path.hash.mode` | enum / int | 1.14.0 |
   | `get radio.rxgain` | on/off | 1.14.1 |
   | `get flood.max.unscoped`, `get flood.max.advert` | int | 1.16.0 |
   | `get cad` | on/off | 1.17.0 |
   | `ver` | free text | all |

   Version comes from owner info; unknown version → attempt all, treat `??:`/`Error` replies as
   "not supported".
7. Status samples #2..#N evenly spaced over `window_s` (N = 5, or 7 when window_s = 1800).
   Between samples a keepalive (`CMD_GET_DEVICE_TIME`) every 60 s, because openHop drops an
   idle companion client after 120 s when the companion was created over REST.
8. Disconnect.

Window choices: 60, 300, 1800 s. Cancel is possible at any point (`_cmd cancel`).
Airtime cost of a review is bounded and shown on the page before starting
(≈ 2 + 5 + N + up to 18 CLI exchanges, each a request + reply).

## Wire facts the parsers rely on (firmware repeater-v1.19.0 unless noted)

- **Status struct** (after the 4-byte tag; openHop push `[0x87][0][pk6][raw]`), little endian:
  `u16 batt_mv @0, u16 tx_queue @2, i16 noise_floor @4, i16 last_rssi @6, u32 recv @8,
  u32 sent @12, u32 tx_air_s @16, u32 uptime_s @20, u32 sent_flood @24, u32 sent_direct @28,
  u32 recv_flood @32, u32 recv_direct @36, u16 err_flags @40, i16 last_snr_x4 @42,
  u16 direct_dups @44, u16 flood_dups @46, u32 rx_air_s @48 (≥ 52 bytes, fw ≥ 1.8.0),
  u32 recv_errors @52 (≥ 56 bytes, fw ≥ 1.12.0)`.
  Before 1.7.0 offset 4 is free-queue length, not noise floor. openHop zero-pads to 56, so a
  field is known only if the firmware version says it exists.
- **err_flags**: 1 = packet pool exhausted, 2 = channel stayed busy 4 s and it transmitted
  anyway (CAD timeout), 4 = radio not in RX for > 8 s, 256 = invalid-UTF-8 CLI text. Sticky
  until `clear stats` or reboot.
- **Airtime counters** are whole seconds since boot, not reset by `clear stats`. rx airtime is
  estimated from length of packets that parsed only. Dup counters saturate at 65535 from
  1.19.0, wrap before.
- **Noise floor** is the mean of 64 RSSI samples taken when idle (samples ≥ floor+14 dB
  ignored), every 2 s, clamped at −120, 0 until first measured and after each AGC reset.
- **Neighbours reply**: `[total u16][count u16]` then `count × (prefix[N], heard_secs_ago u32,
  snr_x4 i8)`. Table holds 50 on most builds (8 on some), none if built without
  `MAX_NEIGHBOURS`; least-recently-heard eviction, no expiry; only repeaters (zero-hop adverts
  or discovery replies).
- **Owner info**: `"firmware\nname\nowner"`.
- **Login**: guest can read status, neighbours, telemetry, owner info. CLI needs admin.

## Snapshot (contract between collect and rules)

```python
{
  "schema": 1,
  "taken_at": float, "window_s": int, "role": "guest|read_only|read_write|admin",
  "target": {"pubkey": str, "name": str},
  "ours": {"freq_mhz": float, "bw_khz": float, "sf": int, "cr": int} | None,
  "firmware": {"text": str|None, "version": (int,int,int)|None, "level": int|None},
  "owner": {"name": str|None, "info": str|None},
  "telemetry": {"voltage": float|None, "mcu_temp_c": float|None},
  "neighbours": {"total": int, "rows": [{"prefix": str, "heard_secs_ago": int, "snr_db": float}]} | None,
  "status": [ {"t": float, "fields": {name: int|float|None}} ],   # parsed, None = not provided
  "settings": {name: value|None},                                  # None = unsupported / no reply
  "missing": [str],                                                # steps that failed
}
```

## Findings (contract between rules and page)

```python
{"id": "noise-floor", "severity": "problem|check|unknown|fine",
 "title": str, "meaning": str, "evidence": [str], "commands": [str],
 "heuristic": bool, "basis": str}   # basis = firmware file:line or the stated rule of thumb
```
Sorted problem → check → unknown → fine, then by rule order. A "Start here" line = first
problem, else first check, else "Nothing to change" (with "some data missing" if any unknown).

## Rules (1.0)

Definitions: `ref = −174 + 10·log10(bw_hz) + 6` (thermal + 6 dB NF; −120.0 dBm at 62.5 kHz).
SF decode limit `lim = {7:−7.5, 8:−10, 9:−12.5, 10:−15, 11:−17.5, 12:−20}`. Rates use
first→last sample deltas when the window is ≥ 59 s and counters advanced, otherwise
since-boot totals (labelled as such). Shares carry ±1 s/elapsed counter precision.

| id | condition → severity | command / note |
|---|---|---|
| `permissions` | guest/ro/rw → unknown "Settings not checked (log in as admin)" | — |
| `noise-floor` | reading 0 → unknown; reading == −120 and ref > −118 → unknown "at reporting limit"; reading − ref > 20 → problem; > 10 → check (heuristic); max − min ≥ 6 across samples and > ref+10 → check | if stuck at −120 and `agc.reset.interval` = 0: `set agc.reset.interval 4` |
| `decode-errors` | fw ≥ 1.12, ≥ 100 receptions; Wilson-95 lower bound of errors/(errors+recv) > 0.15 → check (heuristic); < 100 → unknown | lower bound only: damaged headers never counted |
| `channel-load` | rx share > 0.50 → problem, > 0.25 → check (heuristic); show unslotted-ALOHA loss `1 − e^(−2·rx)`; flood echo `recv_flood/(recv_flood − flood_dups)` ≥ 3 (when ≥ 20 unique, dups not saturated/wrapped) → check | causes: overlapping repeaters, txdelay, region scopes |
| `tx-load` | tx share > duty budget (`1/(1+af)`) − 0.01 → check; tx share > rx share and > 0.05 → check "transmits more than it hears" | look at advert intervals |
| `err-flags` | bit 1 → check "packet pool ran out"; bit 2 → check "sent on a busy channel after 4 s" (+ int.thresh/cad values); bit 4 → check "radio stuck out of receive > 8 s"; bit 256 → fine/info | `clear stats`, review again |
| `tx-queue` | any sample queue ≥ 5 → check | — |
| `neighbours` | table total 0 → check "no neighbour repeaters recorded (or build keeps no table)"; recent (≤ 48 h) 1–2 → check (heuristic); ≥ 3 fine | `discover.neighbors` |
| `link-margin` | margin = snr − lim[sf]; count recent with ≥ 6 dB; 0 → check, < 3 → check (heuristic) | causes list |
| `colocated` | any recent neighbour snr > 12 dB → check (heuristic) | — |
| `prefix-collision` | target's first pubkey byte equals a neighbour's → check (1-byte paths ambiguous) | — |
| `repeat` | `repeat` off → problem "forwarding is off" | `set repeat on` |
| `radio-saved` | `get radio` ≠ ours (freq ±0.001, bw, sf, cr) → problem "saved radio differs; it moves at next reboot" | `set radio <ours>` |
| `txdelay` | 0 → check, suggest 0.5 (firmware default); > 2 (fw < 1.16) → check "clamped to 2 on reboot" | `set txdelay 0.5` |
| `direct-txdelay` | 0 → check, suggest 0.3; > 2 → as above | `set direct.txdelay 0.3` |
| `rxdelay` | 0 < x < 1 → problem "inverted: delays the strongest packets"; x == 1 → check "does nothing"; > 1 → fine (intended) | `set rxdelay 0` |
| `flood-max` | flood.max 0 → problem "forwards no floods"; 1–3 → check; flood.max.advert 0 → check (fw ≥ 1.16); flood.max.unscoped < 3 → check | `set flood.max 64` etc. |
| `flood-advert` | 0 → check "never floods its advert; far nodes can't find it" | `set flood.advert.interval 47` |
| `duty-cycle` | band from `get radio` freq: 869.40–869.65 → 10 %; 863–870 → 1 %; else none. budget `100/(1+af)` > limit → check | `set af <ceil(100/limit − 1)>`; for 1 %: firmware clamps af to 9 on load, so 1 % can't survive a reboot — say so |
| `loop-detect` | fw ≥ 1.14 and off → check | `set loop.detect minimal` |
| `agc` | agc.reset.interval 1–3 → check "rounds to off" | `set agc.reset.interval 4` |
| `busy-wait` | err bit 2 and (int.thresh > 0 or cad on) → check | try `set int.thresh 0` / `set cad off` |
| `battery` | voltage 0/None → unknown; ≤ 2.5 → check "no battery reading"; < 3.0 → problem; < 3.4 → check (Li-ion low); > 4.3 → check | — |
| `clock` | login server time vs ours differs > 300 s → check "clock off; neighbour ages and logins affected" | `clock sync` |
| `firmware` | shows version; < 1.14 → check "no loop detection / path hash modes"; < 1.12 → note error counts unavailable | no online version check |
| `data` | each `missing` step → unknown, listed | — |

Not in 1.0: A/B tuning cycles, Monte Carlo timeout models, LNA toggling, trace-path link
tests, EIRP calculator, clone settings, firmware-update lookups, anything that writes.

## Contracts

**config.json**
```json
{"schema_version": 1,
 "companion": {"name": "", "host": "127.0.0.1", "port": 0},
 "setup": {"retired": [], "remove_failed": []}}
```

**`_cmd` actions** (starter mailbox rules: id format, age window, processed ids)

| action | args | result |
|---|---|---|
| `ping` | — | as starter |
| `prepare` | `pubkey` (64 hex) | `{"ready": true, "name"}` or error |
| `review` | `pubkey` (64 hex), `window_s` ∈ {60,300,1800}, `role` ∈ {guest, read_only, read_write, admin}, `fw_level` int\|null | `{"started": true, "review_id"}`; error if a review is running |
| `cancel` | — | `{"cancelled": bool}` |
| `history` | `pubkey` | `{"reviews": [{"review_id","finished_at","window_s","role","counts"}]}` (≤ 20) |
| `report` | `review_id` | `{"report"}` (≤ 256 KiB) |

**runtime.json** (starter keys plus)
```json
{"companion": {"state": "unset|connecting|connected|error", "error": null, "port": 0},
 "review": {"state": "idle|preparing|running|done|failed|cancelled",
            "review_id": null, "pubkey": null, "step": null, "progress": 0.0,
            "started_at": null, "eta_s": null, "error": null,
            "report": {"findings": [], "start_here": {}, "snapshot_summary": {}} }}
```

**Store** `<data>/advisor.db` (SQLite WAL, secure_delete on): `reviews(review_id PK,
pubkey, name, started_at, finished_at, window_s, role, fw, snapshot_json, findings_json)`;
≤ 20 per repeater, ≤ 500 total, oldest evicted.

## Draft security requirements (to be revised by the threat model)

- **S1 Password:** only ever in the page's login request to openHop. Never in config.json,
  `_cmd`, runtime.json, the store, logs or about.json. The password input is cleared after the
  request; `autocomplete="current-password"` off-by-default question for the threat model.
- **S2 Read-only:** the service's CLI sender accepts only an exact allowlist of command
  strings (the table above); anything else raises. Binary requests only types 6 and 7; no
  `CMD_SEND_LOGIN`, `CMD_LOGOUT` is allowed. A test asserts `set …`, `reboot`, `erase`,
  `clear stats`, `password`, `setperm` are refused.
- **S3 Untrusted mesh data:** every reply is bounded and parsed defensively (lengths checked,
  ints range-checked, text capped and stripped of C0/C1 and bidi controls); rendered only via
  `h()`/textContent; CSP unchanged.
- **S4 Companion bound to 127.0.0.1**, host in config must be loopback.
- **S5 Mesh airtime:** one review at a time; at most one review per repeater per 60 s; fixed
  request budget per review.
- **S6 Admin ACL residue:** after an admin login the remote repeater keeps Advisor's key in
  its ACL with admin rights. The page says so, and offers **Rotate key** (new identity) /
  **Remove**. (Open question below.)

## Open questions for the threat model

1. ACL residue: should Advisor send `CMD_LOGOUT` at the end, or tell the operator to run
   `setperm <advisor key> 0` on the repeater? Logout does not remove the ACL entry in
   firmware. Is the residue acceptable given the companion key lives in openHop?
2. The page holds the password for one request. Anything else needed (no `autocomplete`,
   `type=password`, cleared on error)?
3. Should `role` passed by the page be trusted for gating, or should the service confirm
   admin by trying one harmless CLI read first?
4. Malicious or spoofed repeater replies: is defensive parsing + rendering enough, given
   findings only recommend commands the operator runs by hand?
5. Can a different local process connect to Advisor's companion port (first-come wins) and
   impersonate it while it is idle? Is that worse than the status quo for OpenBot?

---

## Revision 1: threat model accepted (these override the draft above)

**Owner decision (2026-12-15): self-revoke.** An admin login makes the remote repeater save
Advisor's key as a permanent admin (written to flash, never evicted, blank-password re-login
works even after the password changes: firmware `MyMesh.cpp:103-147`, `ClientACL.cpp`), and
openHop exposes companion private keys to any session (`config_export?include_secrets`), any
local process (`CMD_EXPORT_PRIVATE_KEY`) and every plugin (shared uid). So:
- Reviews are **guest by default**. "Also check settings (needs admin; Advisor removes its
  access afterwards)" is an explicit opt-in.
- The read-only rule becomes: **Advisor never changes a repeater's configuration; the only
  write it ever sends is `setperm <its own key> 0`, which removes its own access.**
  (`setperm` with the guest role deletes the ACL entry: `ClientACL.cpp:129-140`.)
- `CMD_LOGOUT` is never used (openHop sends CLI text `logout`, which the firmware doesn't
  know; the ACL entry stays).

Binding requirements (MUST for 1.0 unless marked SHOULD). Each has a test.

- **A1 Self-revoke.** After every review where the login was admin, the final mesh action is
  `setperm <own pubkey hex> 0` (own key from `SELF_INFO`, no other argument), on done, cancel,
  failure and timeout paths. Don't trust its "OK" reply: confirm with A2.
- **A2 Revocation ledger** `<data>/revoke.json` (0600, atomic). `prepare` with
  `admin: true` adds `{pubkey, name, since}` **before** the page logs in. An entry clears only
  when a blank-password `CMD_SEND_LOGIN` from Advisor comes back non-admin or fails. Pending
  entries are retried (blank login → if admin: `setperm` → blank login again) at service
  start and before each review. runtime.json `ledger.pending` drives a persistent page banner
  "Advisor still has admin on X" with the manual command `setperm <advisor key> 0`. Remove /
  Rotate key warn while the ledger is non-empty.
- **A3 Admin opt-in** as above; default role guest.
- **A4 Companion hygiene.** Page creates the identity with `bind_address: 127.0.0.1` and
  verifies it on the listed identity; the service refuses a non-loopback host. The service
  holds the TCP connection only during a review / ledger retry. EOF mid-review = fail with
  "another client took the companion", ledger kept.
- **A5 Target pinning.** Page shows the full 64-hex key with the first 8 hex emphasised;
  warns on duplicate names among adverts and on a known name with a new key (store pins
  name → pubkey after the first review); logs in only to the exact pubkey `prepare` echoed.
- **A6 Password field.** `type=password`, `autocomplete="off"`, unique name/id, no username
  field in the same form, `data-lpignore="true"`, `data-1p-ignore`; cleared in `finally`
  (success, error, timeout) and on `visibilitychange` hidden; never in URLs, console, errors,
  config, `_cmd`, runtime, store, about. Label: "Sent over the mesh, encrypted to <key8>".
  Static test: the password variable appears only in the login call.
- **A7 Frame allowlist at one chokepoint** (companion `_send_frame`): APP_START, DEVICE_QUERY,
  GET_DEVICE_TIME, GET_CONTACT_BY_KEY, ADD_UPDATE_CONTACT, SYNC_NEXT_MESSAGE, SEND_STATUS_REQ,
  SEND_TELEMETRY_REQ, SEND_BINARY_REQ (request types 6, 7 only), SEND_LOGIN (empty password
  only), SEND_TXT_MSG (txt_type 1 only, text passing A8). Everything else raises `NotAllowed`.
  Test iterates 0-255.
- **A8 CLI allowlist**: exactly `contracts.CLI_READS` plus `setperm <own key> 0` (anchored,
  bound to own key). Refuse anything containing `|`, `\n`, `\r`, and anything else.
- **A9 Parser bounds**: neighbours count ≤ 11 and ≤ (len − 4)/(prefix + 5), ≤ 5 pages; CLI reply
  ≤ 160 bytes; owner info ≤ 3 lines, each ≤ 64 chars, C0/C1/bidi stripped; LPP stops at an
  unknown type; status fields only when the firmware version provides them. Fuzz: 10 000
  random/truncated payloads raise only `ParseError`.
- **A10 Commands from templates only**: finding commands are built from `contracts.COMMAND_TEMPLATES`
  with service-formatted numbers and validated against their regexes on output; no remote text
  ever appears in a command.
- **A11 Reply correlation**: one CLI request outstanding; accept replies only from the
  target's key prefix and txt_type CLI_DATA; replies after a timeout are dropped, never
  assigned to the next request.
- **A12 Airtime**: one review at a time; ≤ 6 reviews per hour total; ≤ 1 per repeater per
  10 min; ≤ 45 mesh requests per review (service-side counter, `BudgetExceeded`); abort the
  phase after 3 consecutive timeouts; keepalive (`GET_DEVICE_TIME`) is local only.
- **A13 Telemetry**: request base telemetry only; drop GPS LPP types (136) before storing.
  (openHop's frame server hard-codes all flags for the remote form; we drop location on parse.)
- **A14 Storage**: `<data>` 0700, db 0600, parameterised SQL; `_cmd forget {pubkey}` and
  `forget_all`; runtime.json holds only the current report.
- **A15 `_cmd`**: strict arg allowlists; `review.pubkey` must equal a pubkey prepared in the
  last 10 min; `role` is advisory (decides what to try, never what is allowed).
- **A16 (SHOULD)** CLI correlation via the firmware's `NN|` echo prefix: not in 1.0 (unverified
  on older firmware); A11 ordering instead.
- **A17 (SHOULD)** Remove / Uninstall runs ledger revocation first and blocks if any fail.
- **A18 (SHOULD)** Logs never contain login or CLI frame payloads.

### Contract changes

- `prepare` args: `pubkey` (64 hex), `name` (≤ 32 chars, display only), `admin` (bool).
  Result `{"ready": true, "pubkey", "name", "advisor_key"}`.
- `review` args: `pubkey`, `window_s`, `role`, `fw_level`. Before the CLI phase the service
  sends `ver`; no reply after one retry → settings recorded unknown, CLI phase skipped.
- New `_cmd`: `forget {pubkey}`, `forget_all {}`, `revoke_retry {}` → `{"pending": [...]}`.
- runtime.json adds `"ledger": {"pending": [{"pubkey","name","since","last_error"}]}` and
  `"advisor_key": "<64 hex>|null"`.
- Status window samples: requests are budgeted (A12): 3 (owner, telemetry, ver) + ≤ 5
  neighbour pages + N status (≤ 7) + ≤ 18 settings + 1 setperm + 2 blank logins ≤ 36 < 45.

Accepted risks: password crosses browser → openHop over the same HTTP as the openHop sign-in;
openhop_core holds it in memory until the login reply; all plugin pages share one origin and
JWT; a live admin review can be hijacked by a local process for its duration (bounded by A1,
A12). openHop's own key exposure is a platform issue (not contributed upstream).

---

## Revision 2: security review fixes (these override Revision 1 where they differ)

Verified facts behind them: a MeshCore repeater (repeater-v1.19.0, `MyMesh.cpp:103-125, 722`)
sends **nothing** for a refused login (blank password from a key not in the ACL, guest password
set); a key in the ACL gets its saved permissions back on a blank login; with no guest
password, an unknown key gets guest. openHop turns any RESPONSE from the target that arrives
while a login is pending into the login's answer: a LOGIN_FAIL, or a non-admin LOGIN_SUCCESS.

- **R1 Login outcomes.** `login_blank` returns `admin` (admin code 1 or ACL role 3),
  `not_admin` or `no_reply`. A LOGIN_FAIL is `no_reply`: never a negative proof. The companion
  records every mesh request that ends without its answer (`last_unanswered_at`, and per
  target), including cancelled and cut-off ones.
- **R2 Confirm rule.** An entry is cleared only by a blank login from the entry's own key
  that answers `not_admin`, sent when no request to that repeater went unanswered in the
  previous 45 s (`CONFIRM_QUIET_S`; any session, service start counts), and at least 10 s
  after a setperm (`CONFIRM_DELAY_S`; the firmware writes the ACL 5 s later). If the wait
  can't happen (stop, review cancel), nothing is sent and nothing is cleared. `admin` →
  `still_admin`; `no_reply` → `unconfirmed`.
- **R3 Ledger entries carry the key** (`advisor_key`, `status`, `last_try`, `next_try`,
  `tries`); `clear` can compare-and-clear on `since`. At most 10 entries, never evicted. An
  unreadable ledger fails closed: left untouched, `prepare` / `review` refused.
- **R4 Same key only.** An entry whose key isn't the companion's current one gets no login at
  all (`key_changed`); legacy entries without a key count as `key_changed`, and a repeater
  tracked for another key can't be prepared again until the operator resolves it.
- **R5 Track before every login.** `prepare` always adds the entry, whatever `admin` says.
  A guest review's own first login may clear it at once when R2's quiet condition holds;
  otherwise the end of the review runs the check (and setperm only if still admin).
- **R6 Races.** A retry re-checks "recently prepared / under review" after taking the
  companion lock, skips an entry re-armed while it waited, and clears with compare-and-clear.
- **R7 Retry budget.** Per-entry backoff 60 s ×4, capped at 6 h (`revoke_retry` ignores it,
  still once per 60 s); at most 20 retry mesh requests per hour overall, with a problem shown
  when exhausted; due entries are retried every 30 s when the companion is free. The
  pre-review retry can't skip the target's revoke, whatever it raises.
- **R8 Dismiss** is refused while the repeater is under review or prepared in the last 10 min.
- **R9 Mailbox retention.** `report` / `history` results expire after 120 s, are never written
  to mailbox.json, and are purged by `forget` / `forget_all`; any result is capped at 256 KiB.
- **R10 Shutdown.** A revoke interrupted by shutdown is left to the ledger retry at next start.

Residual risks: the quiet window assumes a late
reply arrives within 45 s of its request being given up; mesh-level duplicate replies are
assumed suppressed by the mesh's packet dedup; logins the page makes through openHop's REST
API outside prepare → review are not tracked.

---

## Revision 3 (draft for threat-model delta): 0.0.2-beta — live review view, context sources

Owner decisions (2026-12-15):
- **The page shows exactly what Advisor is doing**: a phase checklist with every exchange
  (plain-language step, exact command and reply, timing, takeaway) plus a live "What it has
  learned so far" board that becomes the report. No raw bytes.
- **Optional context sources**, used by the rules with every fact tagged by source; the
  repeater's own data wins on disagreement:
  - **Mesh Lens** (if installed on the same repeater): on by default, local, read-only.
  - **CoreScope**: off by default; one instance, picked from a list (scope.txme.sh,
    analyzer.meshtexas.org) or a typed https URL. This **reverses the "no CoreScope"
    decision** for Advisor; it is the first internet egress.
- Ships with the seven fixes from the 0.0.1-beta live test (listed at the end).

### Live view

Phases (fixed order; a phase that doesn't apply is shown skipped with a one-line reason):

| # | id | contents |
|---|---|---|
| 1 | `login` | Advisor's blank-password login: role, firmware level, repeater clock |
| 2 | `identify` | owner info (retried once), telemetry; firmware from owner info, else from `ver` |
| 3 | `neighbours` | repeater's table (paged); Mesh Lens positions and collisions; CoreScope reach/neighbours/health |
| 4 | `settings` | admin only: `ver`, then each version-gated `get` |
| 5 | `counters` | remaining status samples across the window, with a countdown |
| 6 | `history` | CoreScope only: analytics (heard-by trend), observer noise history, battery, clock skew |
| 7 | `cleanup` | `setperm <own key> 0` (resent once if no reply), confirm, disconnect |

**Event contract** (`review.events`, appended by the service, published in runtime.json while
a review runs, stored with the review in SQLite so History can replay it; ≤ 300 per review):

```json
{"seq": 17, "t": 1797371012.4, "phase": "neighbours", "step": "corescope.reach",
 "source": "repeater|meshlens|corescope|advisor",
 "state": "sent|answered|no_answer|retrying|skipped|failed|note",
 "title": "Who hears it, from outside",          // plain language, ≤ 80 chars, no remote text
 "why": "neighbours' view of this repeater",       // optional, ≤ 120 chars
 "request": "GET /api/nodes/dddd9b…/reach?days=7",  // exact, keys shortened to 6 hex + …
 "reply": "14 links",                              // summary or the CLI reply text (cleaned, ≤ 160)
 "ms": 1100, "takeaway": "…", "topic": "links"}    // takeaway ≤ 160 chars
```
Events are updated in place by `seq` (sent → answered). No event ever contains a password
(Advisor has none), CLI text other than the allowlisted reads and the revoke, or full keys
other than the target's and Advisor's own (shown shortened).

**Learned board**: `review.learned` = `{topic: [{"text", "sources": [...], "provisional": bool}]}`
for topics `radio, traffic, links, settings, path_ids, power_clock`, maintained by the service
from takeaways; at the end it is replaced by the report (same topics, final severities).
Header: name, key, role, progress, `mesh_requests`/45, window timer, active sources.

### Context sources

Snapshot gains `context`:
```json
{"sources": {"meshlens": {"state": "used|off|not_installed|stale|invalid", "detail": "…", "updated_at": 0},
             "corescope": {"state": "used|off|unreachable|not_found|invalid", "detail": "…", "instance": "scope.txme.sh"}},
 "meshlens": {"target": {"lat","lon","first_seen","last_seen","advert_count"} | null,
              "collisions": {"1": [{"pubkey","name","active"}], "2": [...], "3": [...]},
              "positions": {"<12-hex prefix>": {"lat","lon","name"}}} | null,
 "corescope": {"node": {...}, "health": {...}, "reach": {...}, "neighbors": {...},
               "analytics": {...}, "observer_metrics": [...], "battery": {...}, "clock_skew": {...}} | null}
```
Every value is validated and capped before it enters the snapshot (types, ranges, string
length, list length ≤ 200).

**Mesh Lens read**: `<plugins>/meshlens/data/runtime.json` where `<plugins>` is the parent of
Advisor's own plugin directory; opened read-only with O_NOFOLLOW, ≤ 4 MiB, used only if
`updated_at` is within 600 s and `version` major is 1; keys used: `collisions`, `map.nodes`.
Never written to; no `_cmd` sent to Mesh Lens.

**CoreScope calls** (service-side; at most 6 per review, 30 per hour, cached 10 min per key):
`/api/stats` (Test button only), `/api/nodes/{key}`, `/api/nodes/{key}/health`,
`/api/nodes/{key}/reach?days=7`, `/api/nodes/{key}/neighbors`, `/api/nodes/{key}/analytics?days=7`,
`/api/nodes/{key}/battery?days=7`, `/api/nodes/{key}/clock-skew`,
`/api/observers/{key}/metrics?since=<7 days>&resolution=1h`. A 404 means "CoreScope doesn't know
this repeater" (not an error). Priority within the 6: health, reach, neighbors, analytics,
observer metrics, battery (clock-skew and node only if budget remains).

### New and changed rules (all tag sources; "rule of thumb" where judgement)

| id | sources | condition → severity |
|---|---|---|
| `path-id` | repeater + Mesh Lens | active repeaters sharing the target's prefix at its `path.hash.mode` size ≥ the firmware drop table value for its `loop.detect` (minimal {1:4,2:2,3:1}, moderate {1:2,2:1,3:1}, strict {1:1,2:1,3:1}) → check "loop detection may drop good floods" (`set loop.detect` one level lower, or `set path.hash.mode 1`); 1-byte mode with ≥ 3 sharing → check "1-byte path ID is crowded" (`set path.hash.mode 1`, needs neighbours ≥ 1.14) |
| `link-distance` | repeater + Mesh Lens | neighbours with positions: margin vs distance; strong (> 12 dB) and < 0.3 km → supports `colocated`; weak (< 0 dB margin) and < 5 km → check "weak link to a nearby repeater" (rule of thumb) |
| `advert-history` | Mesh Lens | target last heard by this openHop > 2 × flood.advert.interval → check "its adverts aren't reaching here" (context only when interval unknown) |
| `link-asymmetry` | repeater + CoreScope | neighbours that are CoreScope direct observers of the target: pairs (target hears X at a dB, X hears target at b dB); ≥ 3 pairs and median(b − a) ≥ 6 dB → check "receive side weaker than transmit side" (causes: local noise, RX gain, feedline/LNA; caveat: transmit powers differ) (rule of thumb) |
| `heard-trend` | CoreScope | analytics heardBy recent median SNR ≤ earlier median − 3 dB → check "heard less well lately" (rule of thumb) |
| `noise-floor` (changed) | repeater (+ CoreScope history) | as before, merged into one finding; meaning mentions weak/garbled mesh traffic also raises it; with ≥ 48 h of observer noise history: classify steady / day-night (≥ 6 dB median difference 10:00-16:00 vs 00:00-05:00 local) / step change (date) and add it |
| `battery` (changed) | + CoreScope | with ≥ 3 days of samples: overnight minimum falling ≥ 0.05 V/day → check "battery not keeping up" (rule of thumb) |
| `clock` (changed) | + CoreScope | drift > 60 s/day → check "clock drifts" with `clock sync` |

Context-only (shown on the board, never findings): relay counts, number of observers,
Mesh Lens census.

### Settings and privacy

Config: `context: {"meshlens": true, "corescope": {"enabled": false, "url": ""}}` (page-owned,
service validates). Settings card: Mesh Lens switch with found/freshness; CoreScope switch,
instance list or https URL, **Test** (`_cmd corescope_test {}` → `/api/stats`), and the notice:
"Advisor sends the public key of the repeater you review to this CoreScope server. Anyone running
it could learn which repeater you're checking, and slow lookups appear on its public /api/perf
page. Nothing else is sent."

Draft security rules (to be revised by the threat-model delta):
- **C1 URL**: https only; host from config; no userinfo/query/fragment/path other than `/`;
  the host must resolve only to public unicast addresses (no loopback, private, link-local,
  CGNAT, multicast, the pod/cluster ranges); connect to the resolved address that was checked
  (no re-resolution between check and connect); no redirects; TLS verified.
- **C2 Paths**: a fixed allowlist; the key is validated 64-hex before formatting; GET only.
- **C3 Limits**: 8 s total timeout per call, 1 MiB body cap (streamed, abort beyond), JSON only,
  6 calls per review, 30 per hour, 10-minute cache; User-Agent `openhop-advisor/<version>`.
- **C4 Untrusted data**: schema-checked, capped; names cleaned like mesh text; never in commands
  or titles; rendered as text only.
- **C5 Failure isolation**: any CoreScope failure → source state + "not enough data"; never fails
  the review.
- **C6 Mesh Lens**: read-only, O_NOFOLLOW, size cap, freshness and schema checks; no writes.
- **C7 Events**: no secrets; remote text cleaned and capped; bounded count; stored with reviews
  (covered by Forget).
- **C8 Docs**: About/ATTRIBUTION/SBOM egress list updated ("nothing outside openHop and the mesh
  unless you turn on CoreScope"); CoreScope (GPL-3.0) is called over its API only, no code used.

### Fixes from the 0.0.1-beta live test
1. Firmware version from `ver` when owner info is lost (snapshot `firmware` updated).
2. Owner info retried once.
3. A setting whose reply is lost becomes "not enough data" in its rule (incl. `loop.detect`,
   `multi.acks`); `data` lists missing settings; "Everything was read" only when true.
4. `cad` before 1.17: "not in this firmware", not "unknown".
5. One noise finding (merged), with the mesh-traffic caveat.
6. Self-removal: the repeater's reply to `setperm <own key> 0` ("OK") is proof of removal
   (clear immediately, compare-and-clear); no reply → resend once in the same session, then the
   blank-login confirm as now.
7. After a reboot (uptime < 6 h): neighbour-table and link-margin rules say "not enough data:
   the table refills after a reboot".

### Revision 3a: threat-model delta accepted (overrides the draft C1-C8 and the phase wiring above)

**Structural change:** CoreScope fetching is its **own task**, started before the companion
session and never awaited inside `_companion_lock` or before cleanup; 20 s wall budget per
review; blocking I/O in `asyncio.to_thread`. Phases 3 and 6 still *display* its results (events
are emitted by the CoreScope task with `phase` set). The mesh session never waits on CoreScope;
rules run after both finish (or CoreScope's budget expires → source state `unreachable`).

Binding requirements (MUST unless SHOULD; each has a test):
- **C1 URL canonical form**: https; port absent or 443; no userinfo/query/fragment; path "" or
  "/". Host must be a hostname (reject anything `ipaddress`/`socket.inet_aton` parse: `127.1`,
  `2130706433`, `0x7f.1`, bracketed IPv6). IDNA → A-label; LDH labels; ≥ 1 dot; ≤ 253 chars;
  stored and displayed as the A-label. Curated list is a code constant.
- **C2 Resolve, vet, pin**: `getaddrinfo(host + ".", 443, SOCK_STREAM)` once per call in a
  thread under the deadline; every address must pass `_public()` (unwrap IPv4-mapped, 6to4,
  Teredo; deny 64:ff9b::/96 and 64:ff9b:1::/48; require `is_global`, not multicast; explicit
  deny list 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16,
  198.18/15, 240/4, ::/128, ::1, fc00::/7, fe80::/10, plus cluster CIDRs as constants); any
  failure refuses the whole call; connect only to a vetted sockaddr; then
  `ctx.wrap_socket(s, server_hostname=host)` and `HTTPSConnection(host, 443, context=ctx)` with
  `conn.sock` preset (no second lookup).
- **C3 Transport**: `ssl.create_default_context()`, TLS ≥ 1.2, hostname checked, no insecure
  option; GET only on the fixed path allowlist; key `[0-9a-f]{64}` before formatting; 3xx = fail;
  only 200 and 404 meaningful; no `urllib.request`, no `set_tunnel` (proxy env vars never apply).
- **C4 Limits**: one 8 s wall-clock deadline (DNS → body) enforced by a watchdog that shuts the
  socket; `Accept-Encoding: identity`, refuse any other `Content-Encoding`, never decompress;
  `Content-Type: application/json` required; body ≤ 1 MiB (Content-Length checked first, bytes
  counted while streaming); `json.loads(parse_constant=raise)`, RecursionError/ValueError caught,
  non-finite floats rejected; one CoreScope call in flight process-wide.
- **C5 Isolation**: as the structural change above. Test: with a hanging CoreScope, time to
  `setperm` equals CoreScope-off within 1 s.
- **C6 Budgets**: reviews 6 calls each and 30/hour; Test button 1 per 10 s and 10/hour; global
  40/hour; cache in memory only, keyed (instance, path), 10 min, cleared on instance change,
  disable, forget and forget_all. Errors reported only as categories `not_public`, `connect`,
  `tls`, `timeout`, `not_corescope`, `too_large`, `not_found`.
- **C7 What is sent**: only the target key, in the path; no Advisor key, names, cookies, auth,
  Referer; User-Agent `openhop-advisor/<major.minor>`.
- **C8 Config**: validated on every use; snapshotted at review start; the active instance
  (A-label) shown in the review header and on every CoreScope-sourced fact and event; SHOULD show
  "instance changed <time>" on the settings card.
- **C9 Outside data in rules**: Mesh Lens and CoreScope facts can only raise `check` or context;
  every command argument comes only from repeater-read values; the repeater wins on disagreement;
  new template exactly `set path.hash.mode 1`; `path-id` counts a colliding node only if
  corroborated (present in Mesh Lens `map.nodes` with `first_seen` ≥ 24 h ago and
  `advert_count` ≥ 2, or seen in a CoreScope path); remote strings never in `title`,
  `takeaway`, learned-board `text` or commands — they go in separate fields rendered as text.
- **C10 Mesh Lens read**: path derived from Advisor's own plugin dir (never config);
  `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `fstat` → `S_ISREG`, ≤ 4 MiB by fstat then
  `read(cap+1)`, in a thread; fresh = `updated_at` within 600 s and ≤ 60 s in the future; schema
  checked (finite in-range lat/lon, names cleaned ≤ 32).
- **C11 Events**: built from service templates; `reply` carries CLI text only for allowlisted
  reads and the revoke; telemetry/owner info summarised (A13 holds); no exception text or IPs,
  error categories only; ≤ 300 events; runtime rewrites ≤ 1/s (SHOULD); Forget purges events and
  the cache.
- **C12 Fix 6**: a `setperm` reply clears the ledger only if: text is exactly `OK`; it came from
  `cli()` for `revoke_command(own key)` under the existing pk6/CLI_DATA/stale-window rules; its
  timestamp (V3 frame bytes 12-16) ≥ the `server_time` of a login in the same session (else fall
  back to the blank-login confirm); entry `advisor_key` equals the session key; compare-and-clear
  on `since`; `REVOKE_RESERVE` covers the one resend. No reply is normal (the firmware addresses
  it to the next ACL client after the array shift) → blank-login confirm as before.
- **C13 Docs**: About, ATTRIBUTION, SBOM egress ("nothing outside openHop and the mesh unless you
  turn on CoreScope"); the notice also says the CoreScope operator sees your public IP; CoreScope
  (GPL-3.0) used over its API only.

Accepted risks: the CoreScope operator sees the homelab IP and review timing; `/api/perf`
publishes slow request paths (CoreScope's design; disclosed); an openHop session can repoint the
instance (it can already export keys); community-observer data can be wrong (bounded by C9);
a reboot within 5 s of `setperm` restores the ACL entry (caught by the next review's checks).

---

## Revision 4 (0.0.4-beta, after code and security review): retries, zero-hop, limits

Owner requests (2026-12-16): no wait between reviews of a local zero-hop repeater; automatic
retries with exponential backoff (CoreScope kept "failing"). Diagnosis first: CoreScope
answered every call since 0.0.3; the "failures" were a dropped `heardBy` (parsed per observer
now) and wording that made "nothing on record" and budget skips read as errors.

Overrides:
- **A12 (limits).** Reviews of a target the service has verified as a direct zero-hop
  neighbour (companion's stored route: known, 0 hops; never the page's word) skip the
  10-minute same-repeater wait and the 6/hour cap, and count instead against
  ZERO_HOP_REVIEWS_PER_HOUR = 20, because a repeater with no stored path back to Advisor
  floods its replies (firmware REPLY_ROUTE_FLOOD), so "local" isn't guaranteed. A route that
  stops being zero-hop between prepare and start is limit-checked before the login. One
  review at a time and the 45-request cap are unchanged. The page treats limits as hints.
- **A12 (phase abort).** A phase stops after MAX_CONSECUTIVE_TIMEOUTS requests in a row that
  failed after all their retries (up to 3 × 3 transmissions); every transmission still counts
  against the 45 cap.
- **Mesh retries.** A timed-out request is retried after 1 s, then 2 s (at most 2), only on a
  known (direct) route, only with budget left for the first attempts still planned; login and
  cleanup steps keep their own handling.
- **A11 (late replies) with retries.** Only a request flagged as a retry may skip the
  late-reply window, and only if it repeats exactly what timed out. When it is answered it is
  itself recorded as unanswered (Revision 2 quiet window) and the window is re-armed, because
  the repeater's reply to the retry may still be in flight. Found by both reviews: without
  this, settings reads could shift by one row with plausible values, and a duplicate status
  reply could reach the confirming login.
- **C6.** Up to 10 CoreScope calls per review (was 6), retries included; 30/hour, 40/hour
  global unchanged. Retries: timeout, connect, server_error (HTTP 5xx), after 0.5 s then 1 s,
  only within the 20 s wall budget. A connection still failing after retries stops the lookups.
- **Wording.** "Nothing on record" answers are neutral; budget skips say "not needed" only when
  every charged lookup was answered, else "call budget used up".
