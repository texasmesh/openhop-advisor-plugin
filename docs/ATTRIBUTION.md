# Licenses and attribution

<!--
  EDIT: this file describes the template's example plugin, Advisor, and is accurate as
  it stands. When you make your own plugin, rewrite every section marked EDIT from your code,
  and keep it in step with about/about.toml (the About tab's source; see docs/ABOUT.md).
  scripts/rename.py already replaces the plugin name and the GitHub repository here.
-->

Advisor is free software under the [MIT License](../LICENSE).
<!-- EDIT: your repository's name, as in LICENSE. -->
Copyright (c) 2026 openhop-plugin-starter contributors.

The plugin page shows the same information on its **About** tab, from
[`about/about.toml`](../about/about.toml).

## Data and services

<!--
  EDIT: one row per outside service your plugin or its page talks to, with the
  attribution and terms it asks for. For example:
  | [OpenStreetMap tiles](https://www.openstreetmap.org/) | Map tiles (opt-in) | Map data © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright) (ODbL); [tile usage policy](https://operations.osmfoundation.org/policies/tiles/) |
-->

Advisor talks to no outside services.

## What leaves the repeater

<!--
  EDIT: one row per destination, from your code, including requests your page makes from
  the browser. Say exactly what is sent and when. Keep "Nothing else; no telemetry" only
  if it is true.
-->

Nothing is sent anywhere unless a feature that needs it is in use. No
telemetry.

| To | What is sent | When |
|---|---|---|
| openHop's plugin manager on this repeater (local socket `plugin-manager.sock`) | A status request for Advisor itself. Stays on this machine. | Every `status_every_s` (default 30 seconds) |

Nothing else; no telemetry. The page loads nothing from other sites.

## Software

<!-- EDIT: name your direct dependencies and their licenses (from each package's metadata). -->

Advisor has no Python dependencies: its service uses only the Python
standard library. The full list of what ships, with versions and licenses, is
in the SBOM (`sbom.cdx.json`, CycloneDX) attached to each
[release](https://github.com/zfouts/openhop-advisor-plugin/releases) and
summarised on the About tab.

Advisor runs as a plugin of openHop Repeater
([openhop-dev](https://github.com/openhop-dev)).

## Fonts

The page and panel titles use [Michroma](https://github.com/googlefonts/Michroma-font)
(`ui/fonts/Michroma-Regular.ttf`), Copyright 2011 The Michroma Project
Authors, under the [SIL Open Font License 1.1](../ui/fonts/OFL.txt). The page
loads no web fonts or scripts from other sites.

## Icon

<!--
  EDIT: replace ui/icon.png with your own, and say where it came from: made for this
  project, generated, commissioned, or third-party with its license.
-->

The icon (`ui/icon.png`) is the template's placeholder (a plug). It is part of
this project, under its license. Replace it with your own.

## Acknowledgements

<!--
  EDIT: credit what your plugin builds on. After renaming, add the template too:
  "openhop-plugin-starter, the template this plugin was made from", linked to the
  template's GitHub page (rename.py rewrites that address in every file, so add it
  afterwards).
-->

- [openHop Repeater](https://github.com/openhop-dev). Advisor is one of
  its plugins.

## Disclaimer

<!-- EDIT: adapt if your plugin needs more (for example, if it installs other plugins). -->

Advisor is open-source software under the MIT license, provided as is,
with no warranty, and we aren't responsible for what happens when you run it.
We test it and run it ourselves, but we're human: mistakes happen, and any
software can have bugs or security holes nobody has found yet.

openHop plugins aren't sandboxed. They run with your repeater's full
permissions, so do your own checks before you install anything. If you install
plugins from a catalogue, whoever controls it decides what your repeater
installs, so only use one run by someone you trust.

We're not affiliated with or endorsed by the openHop project.
