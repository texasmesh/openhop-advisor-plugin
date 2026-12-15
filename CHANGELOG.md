# Changelog

## 0.1.0

First release of the starter.

- A working example plugin: a Python service (config, `_cmd` command mailbox, `runtime.json`, plugin-manager client, prompt shutdown on SIGTERM) and a web page that follows openHop's theme, with a strict content security policy.
- Tests, including `tests/openhop_fake.py`, a stand-in for openHop's plugin manager socket.
- `scripts/rename.py` to turn the template into your plugin; `set_version.py`, `catalogue_entry.py` and `check_wheel_ui.py` for releases.
- A GitHub Actions workflow that lints, tests and builds the wheel, publishes a rolling `edge` pre-release from `main`, and on a `vX.Y.Z` tag publishes the wheel, its `.sha256` and `catalogue-entry.json`.
- Docs: README, `docs/GUIDE.md` (openHop plugin facts), `docs/CATALOGUE.md`, `docs/CONTRACT.md`.
