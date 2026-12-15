# Changelog

## Unreleased: 1.0.0

First release of Advisor.

- Reviews a remote MeshCore repeater over the mesh through Advisor's own openHop companion (created with one click, bound to 127.0.0.1, never advertises).
- Guest reviews by default (status, neighbours, telemetry, owner info); admin review is opt-in and adds the repeater's settings.
- After an admin review Advisor removes its own access with `setperm <its own key> 0`, the only write it makes. A ledger and a page banner track any removal not yet confirmed.
- The password goes from the page straight to openHop's login endpoint; Advisor never sees or stores it.
- Findings with severity, evidence, a firmware basis or a "rule of thumb" label, and copyable commands. Rules cover noise floor, decode errors, channel and transmit load, neighbours and link margin, transmit and receive delays, flood limits, advert intervals, duty cycle, loop detection, battery and clock. Older firmware gets fewer checks.
- Sampling windows of 1, 5 or 30 minutes. Limits: up to 45 mesh requests per review, one review at a time, 6 per hour, one per repeater per 10 minutes.
- Review history (at most 20 per repeater, 500 in all) with Forget buttons. Location telemetry is discarded.
- Contacts nothing outside openHop and the mesh. Python standard library only. About tab, `docs/ATTRIBUTION.md` and a CycloneDX SBOM with each release.

## 0.1.0

Starting point, from openhop-plugin-starter.

- A working example plugin: a Python service (config, `_cmd` command mailbox, `runtime.json`, plugin-manager client, prompt shutdown on SIGTERM) and a web page that follows openHop's theme, with a strict content security policy.
- Tests, including `tests/openhop_fake.py`, a stand-in for openHop's plugin manager socket.
- `scripts/rename.py` to turn the template into your plugin; `set_version.py`, `catalogue_entry.py` and `check_wheel_ui.py` for releases.
- A GitHub Actions workflow that lints, tests and builds the wheel, publishes a rolling `edge` pre-release from `main`, and on a `vX.Y.Z` tag publishes the wheel, its `.sha256` and `catalogue-entry.json`.
- Docs: README, `docs/GUIDE.md` (openHop plugin facts), `docs/CATALOGUE.md`, `docs/CONTRACT.md`.
