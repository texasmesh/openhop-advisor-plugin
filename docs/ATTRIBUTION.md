# Licenses and attribution

Advisor is free software under the [MIT License](../LICENSE).
Copyright (c) 2026 openhop-advisor-plugin contributors.

The plugin page shows the same information on its **About** tab, from
[`about/about.toml`](../about/about.toml). Keep the two in step.

## Data and services

Advisor talks to nothing outside openHop and the mesh unless you turn on CoreScope. It uses openHop's local API on this repeater (to create its companion, list the repeaters openHop has heard, and send your login) and the mesh itself. It does not contact GitHub or any other site.

**CoreScope** is the one outside service, and it is off by default. When you turn it on under Settings → Context, Advisor's service calls the CoreScope instance you chose (`scope.txme.sh` or `analyzer.meshtexas.org` from the list, or an `https` address you type) for public data about the repeater you review. CoreScope is run by other people under its own terms. The calls are made by Advisor's service, not your browser.

**Mesh Lens**, if installed on the same repeater, is read from a local file. It is not an outside service.

When CoreScope is on, the page shows this notice:

> Advisor sends the public key of the repeater you review to this CoreScope server. Anyone running it could learn which repeater you're checking, and slow lookups appear on its public /api/perf page. The server also sees your public IP address. Nothing else is sent: no passwords, no keys of your own.

## What leaves the repeater

| To | What is sent | When |
|---|---|---|
| openHop on this repeater (the page's requests to its API, with your openHop sign-in; stays on this machine) | Create, list and remove Advisor's companion; the list of heard repeaters; the repeater's password, in one login request, which Advisor never sees or stores | When you use Connect, Remove, Rotate key, the repeater list or the login |
| Advisor's own companion in openHop (TCP on 127.0.0.1, a port from 5001 to 5099; stays on this machine) | Companion frames: the requests below | During a review, and when retrying an access removal |
| The repeater you chose, over the mesh (radio) | Short encrypted requests: login, status, telemetry, neighbours, owner info and, in an admin review, read-only settings commands. After an admin review, `setperm <Advisor's own key> 0`, which removes Advisor's access. Up to 45 requests per review, including retries (1 s, then 2 s, only over a known route) | Only while you run a review, and when retrying an access removal |
| Mesh Lens's runtime file on this repeater (`meshlens/data/runtime.json` in the plugins folder; a read-only local file read; stays on this machine) | Nothing is sent. Advisor reads node positions and path-ID collisions, if the file is fresh (under 10 minutes old), at most 4 MiB, and never writes to it | During a review, if Mesh Lens context is on (the default) |
| The CoreScope instance you choose, over the internet (`https`, only if you turn CoreScope on) | A GET request for public data about the reviewed repeater: its public key in the address (`/api/nodes/<key>`, `/health`, `/reach`, `/neighbors`, `/analytics`, `/battery`, `/clock-skew`, and `/api/observers/<key>/metrics`), and `/api/stats` for Test. The server also sees your public IP address and the User-Agent `openhop-advisor/0.0`. No Advisor key, names, cookies or passwords. Slow lookups appear on CoreScope's public `/api/perf` page | During a review, and when you press Test. At most 10 calls per review and 30 per hour, Test at most 10 per hour (one per 10 seconds), 40 per hour overall; answers cached in memory for 10 minutes. Calls only go to public addresses, with certificate checks and no redirects |
| openHop's plugin manager on this repeater (local socket `plugin-manager.sock`; stays on this machine) | A status request for Advisor itself | Every 30 seconds |

Nothing else; no telemetry. The page loads nothing from other sites. Without CoreScope turned on, nothing leaves this machine except the radio traffic to the repeater you chose. Any radio transmission is visible to anyone listening on your mesh frequency, as all mesh traffic is, though the contents are encrypted.

## Software

Advisor's service uses only the Python standard library; `pyproject.toml` lists no runtime dependencies. The full list of what ships, with versions and licenses, is in the SBOM (`sbom.cdx.json`, CycloneDX) attached to each [release](https://github.com/texasmesh/openhop-advisor-plugin/releases) and summarised on the About tab.

Advisor runs as a plugin of openHop Repeater ([openhop-dev](https://github.com/openhop-dev)).

## Rules and firmware

Advisor's rules are written from the MeshCore firmware source ([meshcore-dev/MeshCore](https://github.com/meshcore-dev/MeshCore), MIT License), checked at `repeater-v1.19.0`. No firmware code is included. Each finding names its basis, and thresholds that are judgement rather than firmware fact are labelled "rule of thumb".

## Fonts

The page and panel titles use [Michroma](https://github.com/googlefonts/Michroma-font)
(`ui/fonts/Michroma-Regular.ttf`), Copyright 2011 The Michroma Project
Authors, under the [SIL Open Font License 1.1](../ui/fonts/OFL.txt). The page
loads no web fonts or scripts from other sites.

## Icon

The Advisor logo (`docs/logo.png`) and icon (`ui/icon.png`) were provided
by the project owner. They are part of this project, under its license.

## Acknowledgements

- [MeshCore](https://github.com/meshcore-dev/MeshCore) (MIT), whose firmware source Advisor's rules are based on, and whose companion and repeater protocols Advisor speaks.
- [openHop Repeater](https://github.com/openhop-dev). Advisor is one of its plugins.
- [CoreScope](https://github.com/Kpa-clawbot/CoreScope) (GPL-3.0), the public mesh analyser that Advisor can query when you turn it on. Advisor calls only its public API. No CoreScope code is used or included.
- Mesh Lens, the sibling openHop plugin whose runtime file Advisor can read, locally and read-only.
- [openhop-plugin-starter](https://github.com/texasmesh/openhop-plugin-starter), the template this plugin was made from.
- Inspiration: the idea of a repeater tuning advisor comes from the Repeater Tuning Advisor at [meshcore.nexus/tuner](https://meshcore.nexus/tuner). No code or data from it is used, as it publishes no licence. Its ideas were checked against the firmware source, and several were corrected.

## Disclaimer

Advisor is open-source software under the MIT license, provided as is,
with no warranty, and we aren't responsible for what happens when you run it.
We test it and run it ourselves, but we're human: mistakes happen, and any
software can have bugs or security holes nobody has found yet.

Advisor gives advice only. It never changes a repeater's configuration, and
what you set is up to you. You are responsible for operating your radio
legally, including any duty-cycle limits on your band.

openHop plugins aren't sandboxed. They run with your repeater's full
permissions, so do your own checks before you install anything. If you install
plugins from a catalogue, whoever controls it decides what your repeater
installs, so only use one run by someone you trust.

We're not affiliated with or endorsed by the openHop project or MeshCore.
