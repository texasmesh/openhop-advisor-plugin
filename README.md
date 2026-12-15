# openhop-plugin-starter

A GitHub template for writing your own openHop Repeater plugin. It is a small, working plugin (a Python service plus a web page) with tests, a wheel build, and a release workflow that publishes everything a plugin catalogue needs. Rename it, replace the example behaviour with yours, and ship.

The example does one thing: the page has a **Ping the service** button and a greeting setting. The service reads its config, answers the ping, and reports its status. That is enough to show every moving part: config, commands from the page, runtime state, the plugin-manager socket, theming, and a clean shutdown.

New to writing openHop plugins? Read [docs/GUIDE.md](docs/GUIDE.md) before you write much code. It lists the openHop facts that cost other authors time.

## Your first plugin in 10 minutes

You need Python 3.11 or newer and git. Pick your own plugin id, name and repository; the ones below are examples.

1. **Use this template.** On the template's GitHub page choose **Use this template**, then **Create a new repository**. Name it, for example, `acme/openhop-weather-plugin`.

2. **Clone it.**

   ```sh
   git clone https://github.com/acme/openhop-weather-plugin
   cd openhop-weather-plugin
   ```

3. **Rename it.** One command replaces every placeholder (id, package, distribution, console script, display name, repository) and deletes the template's own `tests/test_rename.py`. Add `--dry-run` first to see what would change.

   ```sh
   python scripts/rename.py --id acme.weather --name "Acme Weather" --repo acme/openhop-weather-plugin
   ```

   Unless you pass them, the package, distribution and script names are derived from the id (`acme_weather`, `openhop-acme-weather-plugin`, `openhop-acme-weather`). Run `python scripts/rename.py --help` for the options.

4. **Make a virtualenv and run the tests.**

   ```sh
   python3 -m venv .venv
   . .venv/bin/activate
   pip install -e ".[dev]"
   ruff check .
   pytest
   ```

5. **Build the wheel.**

   ```sh
   python -m build --wheel
   ```

   The wheel lands in `dist/`, for example `dist/openhop_acme_weather_plugin-0.1.0-py3-none-any.whl`. To confirm every file under `ui/` made it in:

   ```sh
   python scripts/check_wheel_ui.py dist/openhop_acme_weather_plugin-0.1.0-py3-none-any.whl
   ```

6. **Install it on a Repeater.** Open openHop's **Plugins** page, choose **Install**, and upload the wheel. Make sure it is enabled and running.

7. **Open its page** from the Plugins page. Press **Ping the service**: the service answers and the page shows "Pong" with your greeting.

Then make it yours. Re-running steps 4 to 6 after every change works, but see [point 5 in the guide](docs/GUIDE.md#5-reinstalling-the-same-version-changes-nothing): bump the version for every build you install.

## What's in the box

```
openhop-plugin.json        manifest: id, name, version, entry point, UI, default config
config.default.json        default config (also in the manifest's config.defaults)
pyproject.toml             build, console script, wheel data-files, catalogue settings
<package>/                 the service
  main.py                  console entry point; signal handling and a prompt exit
  service.py               reads config.json, runs the _cmd mailbox, writes runtime.json
  manager.py               a small client for openHop's plugin-manager socket
  constants.py             plugin id, display name, timings
ui/                        the plugin page: index.html, css/, js/ (api.js, app.js), fonts/, icon.png
tests/                     tests, and openhop_fake.py, a stand-in for openHop's plugin manager
scripts/
  rename.py                one-shot rename of the template (delete it when you are done)
  set_version.py           stamp one version into pyproject, manifest and __version__
  catalogue_entry.py       print the catalogue entry for a built wheel
  check_wheel_ui.py        fail if a ui/ file is missing from the wheel
.github/workflows/         build-wheel.yml: lint, test, build, publish
docs/                      GUIDE.md, CATALOGUE.md, CONTRACT.md
CHANGELOG.md               release notes; CI reads the section for the tagged version
```

`docs/CONTRACT.md` describes the example's config, command and runtime shapes. After you rename, it is yours to edit or delete. `scripts/rename.py` can be deleted too.

After renaming, also: write your own description in `openhop-plugin.json`, replace `ui/icon.png`, and set `category` and `tags` in the `[tool.openhop-starter]` table of `pyproject.toml`.

## Releasing

1. Set the version everywhere at once:

   ```sh
   python scripts/set_version.py 0.2.0
   ```

   This rewrites `pyproject.toml`, `openhop-plugin.json` and the package's `__version__`.

2. Add a `## 0.2.0` section to `CHANGELOG.md`. CI copies that section into the release notes, so the heading must be exactly `## X.Y.Z`.

3. Commit, push, then tag and push the tag:

   ```sh
   git tag v0.2.0
   git push origin v0.2.0
   ```

CI lints, tests and builds, refuses to publish if the version does not match the tag, and attaches three files to the GitHub Release: the wheel, its `.sha256`, and `catalogue-entry.json`. To list the release in a catalogue, see [docs/CATALOGUE.md](docs/CATALOGUE.md).

Every push to `main` also refreshes a rolling pre-release named `edge`, built with a `+edge.N` version suffix. It is for trying the latest `main`; read [point 10 in the guide](docs/GUIDE.md#10-version-ordering) before installing one by hand.

## Guides

- [docs/GUIDE.md](docs/GUIDE.md): openHop plugin facts, and where the starter handles each.
- [docs/CATALOGUE.md](docs/CATALOGUE.md): listing your plugin in a catalogue.
- [docs/CONTRACT.md](docs/CONTRACT.md): the example plugin's config, commands and runtime file.

## License

MIT. See [LICENSE](LICENSE).
Licenses and attribution, outside services and what leaves the repeater: [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md).
