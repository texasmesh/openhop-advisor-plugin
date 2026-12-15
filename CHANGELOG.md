# Changelog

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
