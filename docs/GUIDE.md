# Developer notes

The user guide for people running a repeater is [USING.md](USING.md); it is the page published on the docs site (see `site.json`).

To work on Advisor:

- Set up, lint, test and build with the commands in the README's Development section.
- `python3 scripts/dev_ui.py` serves `ui/` with a fake openHop behind it, so you can work on the page without a repeater.
- [CONTRACT.md](CONTRACT.md) describes the config, the `_cmd` commands and the runtime file.
- [DESIGN.md](DESIGN.md) explains how Advisor works and why. Its latest revision is the authority for limits and retries.
- [CATALOGUE.md](CATALOGUE.md) covers listing a release in a catalogue, and [ABOUT.md](ABOUT.md) the About tab and SBOM.
- `python3 scripts/check_site_docs.py` checks that the published docs follow the rules, and CI runs it. Update `docs/USING.md` in the same commits as any change it describes.
