# openHop plugin facts

What trips people up when writing a plugin for an openHop Repeater, with what to do about each and where this starter already does it. Facts marked "per openHop 1.1.5" come from reading that release; the starter's code does not encode them, so check them again if you target a newer openHop. `tests/openhop_fake.py` documents, line by line, the openHop source each of its behaviours was copied from.

Names below use the template's own (`advisor/`); after `scripts/rename.py` they carry your package name.

## 1. There is no plugin SDK, and no sandbox

A plugin is a process. openHop gives it two environment variables: `OPENHOP_PLUGIN_ID` and `OPENHOP_PLUGIN_DATA`, the plugin's data directory, which is also its working directory (per openHop 1.1.5). It runs as the same OS user as openHop, with that user's full permissions. Nothing is sandboxed.

**Do:** read only those two variables, keep your files under the data directory, and write code you would trust with the repeater's own account. Install only plugins you trust.

**Starter:** `advisor/main.py` takes the data directory from `OPENHOP_PLUGIN_DATA`; `docs/CONTRACT.md` lists the runtime environment.

## 2. Config is one file that openHop rewrites whole

Settings live in `<data>/config.json`. When your page saves, openHop writes the whole file; it does not merge, and the last writer wins. The page also triggers actions this way: it saves a `_cmd` into the config, and the service answers in `runtime.json` (the page reads it through `/api/plugins/runtime`).

**Do:** always read the saved config, change it, and save all of it back. Give each command a unique id, run each id once, and keep the processed ids on disk. Write `runtime.json` atomically (write a temp file, then rename).

**Starter:** `ui/js/api.js` (`fetchConfig`, `postConfig`, `sendCmd`) never saves a partial config and waits for a pending `_cmd`; `advisor/service.py` runs each `_cmd` id once (`mailbox.json`) and writes `runtime.json` atomically. The shapes are in `docs/CONTRACT.md`.

## 3. The plugin-manager socket

openHop's plugin manager listens on a Unix socket, `<state>/plugin-manager.sock`. A plugin's data dir is `<state>/plugins/<id>/data`, so the socket is three levels up from it. The protocol is newline-delimited JSON, one request per connection: send `{"id": 1, "op": "status", "plugin_id": "..."}` and read one line back, `{"id", "ok": true, "result": ...}` or `{"id", "ok": false, "error": ...}`. There is no authentication; anyone who can open the socket can use it. Two traps (per openHop 1.1.5): `list` replies `{"plugins": [...]}`, not a bare list, and the `state` values are UPPERCASE (`RUNNING`, `STOPPED`, `FAILED`...). When the socket path would be longer than 92 characters, openHop binds one in the temp directory instead.

**Do:** use a short timeout, make the call from a thread so a slow manager cannot stall your loop, and never put openHop's raw error text in your UI (it can contain paths).

**Starter:** `advisor/manager.py` implements all of this, including the long-path fallback and an `OPENHOP_PLUGIN_SOCKET` override. `tests/openhop_fake.py` is a fake manager for tests.

## 4. Stopping: SIGTERM, then SIGKILL after 5 seconds

openHop stops a plugin by sending SIGTERM to its process group and SIGKILL 5 seconds later. A thread stuck in a blocking call must not delay your exit, and a normal Python `asyncio.run()` waits for such threads. Also, if your plugin restarts its own id through the manager, openHop kills you before the call returns: write anything you need to keep first.

**Do:** handle SIGTERM, finish quickly, and exit with `os._exit` after flushing logs if a clean stop stalls. Persist results before you ask for a restart.

**Starter:** `advisor/main.py` stops the service on SIGTERM, starts a 0.9 second watchdog, and leaves with `os._exit` rather than joining threads.

## 5. Reinstalling the same version changes nothing

Installing a version that is already installed does not replace the Python code: openHop reuses the plugin's virtualenv, and pip skips a wheel whose version is already there (per openHop 1.1.5). Your edits will not show up.

**Do:** bump the version for every build you install, even a throwaway test build. See point 10 for which versions to use.

**Starter:** `python scripts/set_version.py 0.1.1-rc.1` changes pyproject, the manifest and `__version__` together.

## 6. Your page is same-origin with openHop's admin UI

openHop serves the plugin page from its own origin, to a signed-in administrator. So the page can call openHop's API (`/api/stats` and the rest) with the user's session, and any script injection into your page is an administrator takeover.

**Do:** never build HTML from strings and never use `innerHTML`. Set text with `textContent`. Ship a strict Content-Security-Policy, with no inline script or style and no CDN. Treat everything the service or the network returns as untrusted.

**Starter:** `ui/index.html` carries the CSP (`default-src 'self'`, no inline anything). `ui/js/api.js` provides `h()`, the only way the page makes DOM: text goes in as text, and `on*`, `style` and `srcdoc` attributes are refused. `str()` bounds every string from the service.

## 7. API tokens are administrator-equivalent

An openHop API token can do whatever an administrator can. A background process gets none from openHop (per openHop 1.1.5).

**Do:** design so the plugin does not need one. If you feel you must ask operators to paste a token, think hard first: you would be storing an administrator credential in a plain file, and the plugin runs unsandboxed. The page does not need one either, because the session cookie is enough.

**Starter:** the service uses no token. `getToken()` in `ui/js/api.js` only forwards a bearer token the page already has, for openHop setups that want one on page requests.

## 8. Wheel layout: manifest and UI go in `share/`

openHop finds a plugin's manifest and serves its UI from `share/openhop/plugins/<id>/` inside the installed wheel. You put them there with `[tool.setuptools.data-files]` in `pyproject.toml`, and that table needs one line per UI subdirectory. Add `ui/img/` without a line and the wheel builds fine, but those files are silently missing at runtime.

**Do:** when you add a `ui/` subdirectory, add a line for it, then run the check.

**Starter:** the data-files table in `pyproject.toml` has a line for `ui/`, `ui/css`, `ui/js` and `ui/fonts`. `python scripts/check_wheel_ui.py dist/<wheel>` fails if any file under `ui/` is not in the wheel; CI runs it on every build.

## 9. Follow the openHop theme

openHop keeps the user's theme in the `openhop_theme` cookie, on the same origin as your page, and sets `data-theme` (and a `dark` class for every theme but `light`) on `<html>`. There are 10 themes: `light`, `dark`, `midnight`, `cyberpunk`, `dracula`, `nord`, `forest`, `synthwave`, `hacker`, `amoled`.

**Do:** read the cookie before first paint, set the same attributes, and re-read when the tab regains focus so a change made in openHop follows you. Style with CSS variables, not fixed colours.

**Starter:** the top of `ui/js/api.js` (`applyTheme`) does this; `ui/css/app.css` defines openHop's colour tokens for every theme.

## 10. Version ordering

The manifest version must look like `X.Y.Z`, optionally followed by `-pre` or `+build` (`scripts/set_version.py` checks this against the pattern openHop validates with). `X.Y.Z+edge.N` sorts above `X.Y.Z` (per openHop 1.1.5), so an edge build you installed by hand makes the real `X.Y.Z` release look older, and openHop will not offer it as an update. `X.Y.Z-rc.N` sorts below `X.Y.Z`.

**Do:** for test builds you install yourself, use pre-release versions such as `0.2.0-rc.1`, then `0.2.0-rc.2`. Reserve the `+edge.N` form for CI's rolling `edge` release, and do not hand-install it on a repeater you want to keep tracking releases.

**Starter:** `scripts/set_version.py` stamps a version into all three places; the workflow uses it to stamp `+edge.N` on `main` builds, and refuses to publish a tagged release whose version does not match the tag.
