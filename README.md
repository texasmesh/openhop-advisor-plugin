# openhop-advisor-plugin

<p align="center"><img src="docs/logo.png" alt="Advisor logo" width="360"></p>

**Advisor** is a plugin for the [openHop](https://openhop.dev) Repeater that reviews a MeshCore repeater you operate. It reads the repeater's status, neighbours and settings over the mesh, and tells you what looks wrong, why, and which commands to run to fix it. It never changes the repeater's configuration. It shows you the commands, and you run them.

It needs openHop Repeater 1.1.4 or newer, and a MeshCore repeater to review.

## What a review checks

A review logs in to the repeater, reads what it will share, samples its status for 1, 5 or 30 minutes, and turns the numbers into findings. Each finding has a severity (problem, check, unknown or fine), a plain explanation, the evidence, and the commands to run.

- **Radio and noise:** the noise floor against what your bandwidth should give, a noise floor that swings, a saved radio setting that differs from the mesh's, forwarding turned off.
- **Traffic:** how much of the time the repeater spends receiving and sending, how often it hears the same flood again, receive errors, and a transmit queue that backs up.
- **Neighbours:** how many repeaters it hears, how strong their links are, neighbours so close they may overload it, and neighbours that share its first key byte.
- **Settings** (admin review only): the transmit delays, the receive delay, flood limits, the advert intervals, the duty cycle against your band's legal limit, loop detection, and the automatic gain reset.
- **Health:** battery voltage, error flags the firmware keeps, the repeater's clock, and its firmware version.

Rules come from the MeshCore firmware source. Where a threshold is a judgement rather than a firmware fact, the page marks it **rule of thumb**.

Older firmware gets fewer checks: the noise floor needs 1.7.0 or newer, receive errors 1.12.0, loop detection 1.14.0 and scoped flood limits 1.16.0. Advisor tells you what it could not check.

## Privacy and security

- **Your password never reaches Advisor.** The page sends it straight to openHop's own login endpoint. Advisor never sees it and never stores it.
- **Guest reviews by default.** A guest review reads status, neighbours, telemetry and owner info, and needs no password you wouldn't give a guest. Settings are checked only if you choose an admin review.
- **Advisor removes its own access.** MeshCore keeps the key of anyone who logs in as admin as a permanent admin, even after you change the password. So after an admin review Advisor runs `setperm <its own key> 0` on the repeater, which deletes its own entry. That is the only write Advisor ever makes.
- **A ledger tracks it.** Until a removal is confirmed, Advisor keeps a record, retries it at start-up and before each review, and shows a banner on its page. The banner has the command to run by hand if it can't.
- **Its own companion.** Advisor uses its own openHop companion, created with one click on its page. It is bound to `127.0.0.1` and never advertises.
- **Nothing leaves openHop and the mesh.** No CoreScope, no GitHub, no internet. Advisor talks to openHop on this machine and to the repeater you pick, over the mesh.
- **Everything the repeater sends back is treated as untrusted.** Replies are length-checked and cleaned, and shown as plain text. Commands in findings come from fixed templates, never from remote text.
- **Location is discarded.** The repeater's location telemetry is dropped before anything is stored.

openHop plugins aren't sandboxed and run as the same operating-system user as openHop. Install only plugins you trust.

## Install

Either:

- Install **Advisor** from the [openCatalog plugin](https://github.com/zfouts/openhop-opencatalog-plugin), which reads the [zfouts/opencatalog](https://github.com/zfouts/opencatalog) catalogue; or
- Download `openhop_advisor_plugin-<version>-py3-none-any.whl` from the [Releases page](https://github.com/zfouts/openhop-advisor-plugin/releases) and upload it with **Install** on the repeater's **Plugins** page.

Then enable **Advisor**.

## First run

1. Open Advisor's page and choose **Connect**. This creates the Advisor companion in openHop. If openHop says a restart is required, restart it.
2. Pick a repeater from the list of ones openHop has heard. If yours isn't there, paste its public key.
3. Choose the sampling window and the kind of review (guest, or admin to check settings), type the password, and start.
4. Read the findings, starting with **Start here**.

[docs/GUIDE.md](docs/GUIDE.md) walks through each step and what to do when one fails.

## Limits

Each review uses the mesh, so Advisor limits itself.

- Up to 45 short requests per review.
- One review at a time.
- At most 6 reviews an hour.
- At most one review per repeater every 10 minutes.

## Data it keeps

Review history (the snapshot and findings of each review) is stored in the plugin's data folder, mode `0600`: at most 20 per repeater and 500 in all, oldest dropped first. **Forget this repeater** and **Forget all** delete one repeater's history, or all of it. The password is never stored.

## Development

You need Python 3.10 or newer. Advisor's service uses only the Python standard library.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest
python -m build --wheel
python3 scripts/dev_ui.py
```

`scripts/dev_ui.py` serves the page locally for working on it. [docs/DESIGN.md](docs/DESIGN.md) explains how Advisor works and why, [docs/CONTRACT.md](docs/CONTRACT.md) describes its config and commands, and [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md) lists licences and credits. To list a release in a catalogue, see [docs/CATALOGUE.md](docs/CATALOGUE.md).

## License

MIT. See [LICENSE](LICENSE).
Licenses and attribution, outside services and what leaves the repeater: [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md).
