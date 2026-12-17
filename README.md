# openhop-advisor-plugin

<p align="center"><img src="docs/logo.png" alt="Advisor logo" width="360"></p>

**Advisor** is a plugin for the [openHop](https://openhop.dev) Repeater that reviews a MeshCore repeater you operate. It reads the repeater's status, neighbours and settings over the mesh, and tells you what looks wrong, why, and which commands to run to fix it. It never changes the repeater's configuration. It shows you the commands, and you run them.

It needs openHop Repeater 1.1.4 or newer, and a MeshCore repeater to review.

## What a review checks

A review logs in to the repeater, reads what it will share, samples its status for 1, 5 or 30 minutes, and turns the numbers into findings. Each finding has a severity (problem, check, unknown or fine), a plain explanation, the evidence, the source of each fact, and the commands to run.

The review page shows the whole thing as it happens: seven phases (log in, identify, neighbours, settings, watch the counters, outside history, remove Advisor's access and confirm), each with the exact exchange, how long it took and what Advisor took from it, and a live **What it has learned so far** board that becomes the report when the review ends.

- **Radio and noise:** the noise floor against what your bandwidth should give, a noise floor that swings, a saved radio setting that differs from the mesh's, forwarding turned off.
- **Traffic:** how much of the time the repeater spends receiving and sending, how often it hears the same flood again, receive errors, and a transmit queue that backs up.
- **Neighbours:** how many repeaters it hears, how strong their links are, neighbours so close they may overload it, and neighbours that share its first key byte.
- **Settings** (admin review only): the transmit delays, the receive delay, flood limits, the advert intervals, the duty cycle against your band's legal limit, loop detection, and the automatic gain reset.
- **Health:** battery voltage, error flags the firmware keeps, the repeater's clock, and its firmware version.

- **Context** (optional): Mesh Lens and CoreScope can add neighbour positions, repeaters that share your path ID, how well others hear you, and noise, battery and clock history. See [Context sources](#context-sources).

Rules come from the MeshCore firmware source. Where a threshold is a judgement rather than a firmware fact, the page marks it **rule of thumb**.

Older firmware gets fewer checks: the noise floor needs 1.7.0 or newer, receive errors 1.12.0, loop detection 1.14.0 and scoped flood limits 1.16.0. Advisor tells you what it could not check.

## Context sources

Advisor can add facts from two other places. Every finding and every fact on the board is tagged with where it came from: **repeater**, **Mesh Lens** or **CoreScope**.

- **The repeater itself** is always used, and it wins. If outside data disagrees with what the repeater reports, the repeater's data is used.
- **Mesh Lens** is on by default. If the Mesh Lens plugin is installed on the same repeater, Advisor reads its runtime file (a local, read-only file read) for node positions and repeaters that share a path ID. Nothing leaves the machine, and Advisor never writes to Mesh Lens.
- **CoreScope** is off by default. It is a public mesh analyser. When you turn it on, Advisor asks it how others hear the repeater and for its noise, battery and clock history.

Outside data can only produce **worth checking** and context. It never produces **problem**, and the only commands it can lead to are `set path.hash.mode 1`, `set loop.detect <level>` and `clock sync`.

Turn them on and off under **Settings → Context**. For CoreScope, pick `scope.txme.sh` or `analyzer.meshtexas.org`, or type an `https` address, and use **Test** to check it answers.

When CoreScope is on, Advisor shows this notice:

> Advisor sends the public key of the repeater you review to this CoreScope server. Anyone running it could learn which repeater you're checking, and slow lookups appear on its public /api/perf page. The server also sees your public IP address. Nothing else is sent: no passwords, no keys of your own.

## Privacy and security

- **Your password never reaches Advisor.** The page sends it straight to openHop's own login endpoint. Advisor never sees it and never stores it.
- **Guest reviews by default.** A guest review reads status, neighbours, telemetry and owner info, and needs no password you wouldn't give a guest. Settings are checked only if you choose an admin review.
- **Advisor removes its own access.** MeshCore keeps the key of anyone who logs in as admin as a permanent admin, even after you change the password. So after an admin review Advisor runs `setperm <its own key> 0` on the repeater, which deletes its own entry. That is the only write Advisor ever makes.
- **A ledger tracks it.** Until a removal is confirmed, Advisor keeps a record, retries it at start-up and before each review, and shows a banner on its page. The banner has the command to run by hand if it can't.
- **Its own companion.** Advisor uses its own openHop companion, created with one click on its page. It is bound to `127.0.0.1` and never advertises.
- **Nothing outside openHop and the mesh unless you turn on CoreScope.** No GitHub, no telemetry. Advisor talks to openHop on this machine and to the repeater you pick, over the mesh. CoreScope is off by default. If you turn it on, Advisor's service (not your browser) calls the instance you chose, over `https` with certificate checks and only to public addresses. It sends the reviewed repeater's public key in the address, and the server sees your public IP and the User-Agent `openhop-advisor/0.0`. See [Context sources](#context-sources).
- **Mesh Lens is read locally.** The read stays on the repeater.
- **Everything the repeater sends back is treated as untrusted.** Replies are length-checked and cleaned, and shown as plain text. Commands in findings come from fixed templates, never from remote text.
- **Location is discarded.** The repeater's location telemetry is dropped before anything is stored.

openHop plugins aren't sandboxed and run as the same operating-system user as openHop. Install only plugins you trust.

## Install

Either:

- Install **Advisor** from the [openCatalog plugin](https://github.com/texasmesh/openhop-opencatalog-plugin), which reads the [texasmesh/opencatalog](https://github.com/texasmesh/opencatalog) catalogue; or
- Download `openhop_advisor_plugin-<version>-py3-none-any.whl` from the [Releases page](https://github.com/texasmesh/openhop-advisor-plugin/releases) and upload it with **Install** on the repeater's **Plugins** page.

Then enable **Advisor**.

## First run

1. Open Advisor's page and choose **Connect**. This creates the Advisor companion in openHop. If openHop says a restart is required, restart it.
2. Pick a repeater from the list of ones openHop has heard. If yours isn't there, paste its public key.
3. Choose the sampling window and the kind of review (guest, or admin to check settings), type the password, and start.
4. Read the findings, starting with **Start here**.

[The user guide (docs/USING.md)](docs/USING.md) walks through each step and what to do when one fails.

## Limits

Each review uses the mesh, so Advisor limits itself.

- Up to 45 short requests per review.
- One review at a time.
- At most 6 reviews an hour.
- At most one review per repeater every 10 minutes.

**No wait for local repeaters.** If Advisor's companion has a known direct route with 0 hops to the repeater, the 10-minute wait and the 6-an-hour cap don't apply; instead, local reviews are capped at 20 an hour, because a repeater with no stored path back to Advisor can still flood its replies. Advisor's service checks the route itself from the companion's stored route, never from the page. One review at a time and the 45-request cap still apply. A repeater's first review counts normally, because its route isn't known yet.

**Retries.** A request that gets no answer is retried after 1 s, then 2 s (at most twice), and only when the route to the repeater is known, so a retry goes direct and never floods the mesh. Every attempt counts toward the 45 requests. The login and the access-removal steps keep their own handling. A phase stops early after 3 requests in a row fail all their retries.

If you turn on CoreScope, Advisor also limits what it asks of it: at most 10 calls per review and 30 per hour, plus up to 10 an hour for the **Test** button and 40 an hour overall. Answers are cached in memory for 10 minutes. A timeout, connection failure or server error (HTTP 5xx) is retried after 0.5 s, then 1 s (at most twice per lookup) inside the 20-second budget, and each attempt counts as a call. A connection that still fails stops the lookups; a slow or failing endpoint moves on to the next.

CoreScope answers are shown plainly. "Nothing on record" (for example no noise history because the repeater doesn't report as an observer, or no battery history) is a neutral note, not a failure, and a lookup skipped because the call budget is used shows as "not needed". Heard-by data is used per observer, for example "heard by 1 observer, median +12 dB, 6009 packets", and link asymmetry prefers each observer's median SNR.

## Data it keeps

Review history (the snapshot, findings and step-by-step record of each review) is stored in the plugin's data folder, mode `0600`: at most 20 per repeater and 500 in all, oldest dropped first. **Forget this repeater** and **Forget all** delete one repeater's history, or all of it. The password is never stored.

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

## Support

If Advisor is useful to you, you can [buy me a coffee](https://buymeacoffee.com/zfouts).

## License

MIT. See [LICENSE](LICENSE).
Licenses and attribution, outside services and what leaves the repeater: [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md).
