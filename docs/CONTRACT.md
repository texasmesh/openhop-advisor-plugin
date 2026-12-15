# Starter contract

The shared shapes every part of the template builds against. Change them here first.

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
starter_example/           the service: __init__ (__version__), constants, main, service, manager
ui/                        index.html, icon.png, css/app.css, js/api.js, js/app.js, fonts/
tests/                     openhop_fake.py (openHop plugin manager fake), test_*.py
scripts/                   rename.py, set_version.py, catalogue_entry.py, check_wheel_ui.py
.github/workflows/         build-wheel.yml
docs/                      CONTRACT.md (this), GUIDE.md, CATALOGUE.md
```

## Runtime environment (given by openHop)

`OPENHOP_PLUGIN_ID`, `OPENHOP_PLUGIN_DATA` (the data dir; the process's working
directory). The plugin-manager socket is `<data>/../../../plugin-manager.sock`, or
`OPENHOP_PLUGIN_SOCKET` when set.

## config.json

```json
{"schema_version": 1, "greeting": "Hello from Starter Example", "status_every_s": 30}
```

- `greeting`: string, 1-80 chars after strip (else the default, with a problem).
- `status_every_s`: integer 10-3600 (else 30, with a problem).
- `_cmd`: the mailbox, below. Unknown keys are kept and ignored.

## `_cmd` mailbox

`{"id": "c-<13-digit ms>-<1-16 [a-z0-9]>", "action": "...", "args": {...}}`. Each id runs once
(processed ids are kept durably in `<data>/mailbox.json`, last 200). Ids older than 10
minutes or more than 2 minutes in the future are recorded as `{"ok": false, "error": "expired"}`.
Unknown args keys are an error.

| action | args | result |
|---|---|---|
| `ping` | none | `{"pong": true, "greeting": "<config greeting>", "pings": <total since start>}` |

## runtime.json (written atomically, at least every 5 s)

```json
{
  "version": "0.1.0",
  "updated_at": 1797030900.1,
  "greeting": "Hello from Starter Example",
  "pings": 0,
  "problems": ["..."],
  "manager": {"reachable": true, "error": null, "state": "running", "checked_at": 1797030900.0},
  "mailbox": {"processed": ["..."], "results": {"<id>": {"ok": true, "result": {}}}}
}
```

`manager` comes from the plugin manager's `status` op for this plugin's own id, every
`status_every_s` (state lowercased). `mailbox.results` keeps the last 50.
