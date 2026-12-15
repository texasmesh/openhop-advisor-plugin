# Licenses and attribution

Advisor is free software under the [MIT License](../LICENSE).
Copyright (c) 2026 openhop-advisor-plugin contributors.

The plugin page shows the same information on its **About** tab, from
[`about/about.toml`](../about/about.toml). Keep the two in step.

## Data and services

Advisor talks to no outside services. It uses openHop's local API on this repeater (to create its companion, list the repeaters openHop has heard, and send your login) and the mesh itself. It does not contact CoreScope, GitHub or any other site, and it uses no third-party data.

## What leaves the repeater

| To | What is sent | When |
|---|---|---|
| openHop on this repeater (the page's requests to its API, with your openHop sign-in; stays on this machine) | Create, list and remove Advisor's companion; the list of heard repeaters; the repeater's password, in one login request, which Advisor never sees or stores | When you use Connect, Remove, Rotate key, the repeater list or the login |
| Advisor's own companion in openHop (TCP on 127.0.0.1, a port from 5001 to 5099; stays on this machine) | Companion frames: the requests below | During a review, and when retrying an access removal |
| The repeater you chose, over the mesh (radio) | Short encrypted requests: login, status, telemetry, neighbours, owner info and, in an admin review, read-only settings commands. After an admin review, `setperm <Advisor's own key> 0`, which removes Advisor's access. Up to 45 requests per review | Only while you run a review, and when retrying an access removal |
| openHop's plugin manager on this repeater (local socket `plugin-manager.sock`; stays on this machine) | A status request for Advisor itself | Every `status_every_s` (default 30 seconds) |

Nothing else; no telemetry. The page loads nothing from other sites. Any radio transmission is visible to anyone listening on your mesh frequency, as all mesh traffic is, though the contents are encrypted.

## Software

Advisor's service uses only the Python standard library; `pyproject.toml` lists no runtime dependencies. The full list of what ships, with versions and licenses, is in the SBOM (`sbom.cdx.json`, CycloneDX) attached to each [release](https://github.com/zfouts/openhop-advisor-plugin/releases) and summarised on the About tab.

Advisor runs as a plugin of openHop Repeater ([openhop-dev](https://github.com/openhop-dev)).

## Rules and firmware

Advisor's rules are written from the MeshCore firmware source ([meshcore-dev/MeshCore](https://github.com/meshcore-dev/MeshCore), MIT License), checked at `repeater-v1.19.0`. No firmware code is included. Each finding names its basis, and thresholds that are judgement rather than firmware fact are labelled "rule of thumb".

## Fonts

The page and panel titles use [Michroma](https://github.com/googlefonts/Michroma-font)
(`ui/fonts/Michroma-Regular.ttf`), Copyright 2011 The Michroma Project
Authors, under the [SIL Open Font License 1.1](../ui/fonts/OFL.txt). The page
loads no web fonts or scripts from other sites.

## Icon

The icon (`ui/icon.png`) is the starter template's placeholder (a plug). It is part of this project, under its license.

## Acknowledgements

- [MeshCore](https://github.com/meshcore-dev/MeshCore) (MIT), whose firmware source Advisor's rules are based on, and whose companion and repeater protocols Advisor speaks.
- [openHop Repeater](https://github.com/openhop-dev). Advisor is one of its plugins.
- [openhop-plugin-starter](https://github.com/zfouts/openhop-plugin-starter), the template this plugin was made from.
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
