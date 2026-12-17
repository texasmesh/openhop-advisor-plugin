# Changelog

## Unreleased

### Fixed

- If the companion ever fails to report its own key, logging in is refused
  with a clear message, and removing access is skipped and retried later.
  Before, this relied on a check that Python can be told to skip.

### Changed

- New logo and icon, cut out on a transparent background so they sit on
  light and dark pages alike.

## 1.0.1

Repository moved to github.com/texasmesh; links updated. Catalogue category is now monitoring. No functional change.

## 1.0.0

Fixed, from the 0.0.4-beta live test:

- When CoreScope's time budget ran out, everything CoreScope had already answered was thrown away and the source shown as "unreachable" (a slow links lookup and its retry used up the 20 seconds after six answers). Answers are now kept; only the unfinished lookups are marked failed, and the source reads "used, N answers; ran out of time".
- Timeouts on the links and node lookups, which only add context and can be slow on large CoreScope instances, are no longer retried.

## 0.0.4-beta

New:

- **No wait for local repeaters.** When Advisor's companion has a known direct route with 0 hops to the repeater, the 10-minute wait per repeater and the 6-reviews-per-hour cap no longer apply; local reviews have their own cap of 20 an hour instead (a repeater with no stored path back to Advisor can still flood its replies). The service checks the route itself, never from the page. One review at a time and the 45-message cap still apply, and a repeater's first review counts normally.
- **Automatic retries.** A mesh request with no answer is retried after 1 s, then 2 s (at most twice), only when the route is known so it never floods. Every attempt counts toward the 45-message limit. A phase stops early after 3 requests in a row fail all their retries.
- The live view shows retried exchanges as "retrying" rows followed by "(retry n of 2)" rows.
- CoreScope timeouts, connection failures and server errors (HTTP 5xx) are retried after 0.5 s, then 1 s, inside the 20-second budget.
- Heard-by data per observer is used, for example "heard by 1 observer, median +12 dB, 6009 packets"; link asymmetry prefers each observer's median SNR.

Changed:

- CoreScope calls per review: up to 10 (was 6). Still 30 per hour, 40 per hour overall with Test.
- "Nothing on record" CoreScope answers (no noise history because the repeater isn't an observer, no battery history) are neutral notes, not failures. Lookups skipped because the call budget is used show as "not needed".
- A CoreScope connection that still fails after retries stops the lookups; a slow or failing endpoint moves on to the next.

Fixed:

- Reviews of a repeater next to Advisor's companion are no longer held up by waits meant for repeaters far away over the mesh.
- A single lost request no longer drops a step; it is retried first.
- A retry that took the late reply to an earlier attempt could leave the retry's own reply in flight, where it could answer the next, different request (settings shifted by one row). Found in review before release; retries now re-arm the late-reply window.
- A reported airtime factor outside 0-99 no longer crashes the duty-cycle and transmit-load checks.
- CoreScope heard-by data was dropped and shown as "no heard-by data" whenever CoreScope had no week-on-week trend for the repeater; the per-observer counts and SNR are now read.

## 0.0.3-beta

Fixed, from the 0.0.2-beta live test:

- A CoreScope lookup that times out no longer stops the rest. On scope.txme.sh the links lookup (`/reach`) took longer than 8 s, and Advisor then skipped neighbours, analytics, noise history, battery and clock. Now only a failure that affects the whole server (can't connect, certificate problem, address not public) stops the lookups; anything else moves on to the next one.
- The links lookup, which only adds context and is the slowest for the server, is now asked last.
- The "Outside history" phase now says "CoreScope didn't answer its history questions" when that is what happened.

## 0.0.2-beta

Advisor now shows every step of a review as it happens, can add optional outside context, and fixes the seven known issues from 0.0.1-beta.

New:

- **Live review view.** Seven phases (log in, identify, neighbours, settings, watch the counters, outside history, remove Advisor's access and confirm), each with the exact exchange, its timing and what Advisor took from it, and a live **What it has learned so far** board that becomes the report. History replays a past review's steps.
- **Sources.** Every finding and fact carries a source tag (repeater, Mesh Lens or CoreScope). The repeater's own data wins when sources disagree. Outside data can only produce "worth checking" and context, never "problem", and only the commands `set path.hash.mode 1`, `set loop.detect <level>` and `clock sync`.
- **Settings → Context** (the Companion tab is now **Settings**):
  - **Mesh Lens**, on by default: a local, read-only read of the Mesh Lens plugin's runtime file on the same repeater. Adds neighbour positions and path-ID collisions.
  - **CoreScope**, off by default: pick `scope.txme.sh` or `analyzer.meshtexas.org`, or type an `https` address, and press **Test**. The service (not the browser) calls it, only to public addresses over `https` with certificate checks, at most 6 calls per review and 30 per hour (Test 10 per hour, 40 per hour overall), cached 10 minutes in memory. It sees the reviewed repeater's public key, your public IP and the User-Agent `openhop-advisor/0.0`, and slow lookups appear on its public `/api/perf` page. A privacy notice says so. CoreScope is GPL-3.0; Advisor calls only its public API and uses none of its code.
- **New rules:** path-ID collisions against loop detection, link distance, advert history, link asymmetry, a falling heard-by trend, noise history (steady, day-night or step change), battery trend and clock drift.
- Self-removal also accepts the repeater's own "OK" reply to `setperm` as proof (under strict conditions), so access removal confirms more often.
- "Contacts nothing outside openHop and the mesh" is now "nothing outside openHop and the mesh unless you turn on CoreScope". About tab, `docs/ATTRIBUTION.md` and the egress list are updated.

Fixed (the known issues from 0.0.1-beta):

- The firmware version now comes from `ver` when the owner-info request is lost, and owner info is retried once.
- A setting whose CLI reply is lost (for example `loop.detect` or `multi.acks`) is reported as "not enough data", and "Everything was read" appears only when it is true.
- `cad` on firmware before 1.17 says "not in this firmware" instead of unknown.
- The noise floor gives one finding instead of two with the same evidence, and its text says weak or garbled mesh traffic also raises the reading.
- Self-removal no longer depends only on a later blank-password login: the repeater's "OK" reply confirms it, and a `setperm` that gets no reply is resent once in the same session before the ledger takes over.
- Right after a repeater reboots, an empty neighbour table (and the link-margin rule) says "not enough data: the table refills after a reboot" instead of "worth checking".

## 0.0.1-beta

First beta of Advisor. Tested live against one MeshCore v1.16.0 repeater.

- Reviews a remote MeshCore repeater over the mesh through Advisor's own openHop companion (created with one click, bound to 127.0.0.1, never advertises).
- Guest reviews by default (status, neighbours, telemetry, owner info); admin review is opt-in and adds the repeater's settings.
- After an admin review Advisor removes its own access with `setperm <its own key> 0`, the only write it makes. A ledger and a page banner track any removal not yet confirmed.
- The password goes from the page straight to openHop's login endpoint; Advisor never sees or stores it.
- Findings with severity, evidence, a firmware basis or a "rule of thumb" label, and copyable commands. Rules cover noise floor, decode errors, channel and transmit load, neighbours and link margin, transmit and receive delays, flood limits, advert intervals, duty cycle, loop detection, battery and clock. Older firmware gets fewer checks.
- Sampling windows of 1, 5 or 30 minutes. Limits: up to 45 mesh requests per review, one review at a time, 6 per hour, one per repeater per 10 minutes.
- Review history (at most 20 per repeater, 500 in all) with Forget buttons. Location telemetry is discarded.
- Contacts nothing outside openHop and the mesh. Python standard library only. About tab, `docs/ATTRIBUTION.md` and a CycloneDX SBOM with each release.

Known issues (fixes planned for the next beta):

- When the owner-info request is lost on air, the firmware version shows as unknown even though `ver` read it, and the first status sample loses its version-gated fields. Owner info is not retried.
- A setting whose CLI reply is lost (for example `loop.detect` or `multi.acks`) is not always reported as "not enough data", and "Everything was read" can still appear.
- `cad` shows as unknown on firmware before 1.17, where the setting doesn't exist.
- The noise floor can produce two findings with the same evidence, and its text doesn't mention that weak or garbled mesh traffic also raises the reading.
- Self-removal is confirmed only by a later blank-password login; the repeater's own reply to `setperm` is not yet used as proof, and a `setperm` that gets no reply is not resent in the same session (the ledger retries it later).
- Right after a repeater reboots, the empty neighbour table is reported as "worth checking" instead of "not enough data".
