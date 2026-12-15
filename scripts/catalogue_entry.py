#!/usr/bin/env python3
"""Emit the openHop plugin catalogue entry for a built wheel.

Prints a JSON object in the shape the openhop-plugin-catalogue repository
expects (schema 2): identity from openhop-plugin.json and pyproject.toml,
the exact GitHub Release wheel URL, and the wheel's SHA-256 digest.

    python scripts/catalogue_entry.py dist/<name>-1.0.0-py3-none-any.whl

repository, category, tags and logo come from pyproject.toml's
[tool.openhop-starter] table. The source revision defaults to GITHUB_SHA,
then to `git rev-parse HEAD`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_revision() -> str:
    rev = os.environ.get("GITHUB_SHA")
    if not rev:
        rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if len(rev) != 40:
        raise SystemExit(f"source revision is not a 40-character SHA: {rev!r}")
    return rev


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("wheel", type=Path, help="path to the built wheel")
    parser.add_argument("--revision", help="source commit (default: GITHUB_SHA or git HEAD)")
    parser.add_argument("--tag", help="release tag the wheel is attached to "
                        "(default: v<version>; the rolling main build uses edge)")
    args = parser.parse_args()

    manifest = json.loads((ROOT / "openhop-plugin.json").read_text(encoding="utf-8"))
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    settings = pyproject.get("tool", {}).get("openhop-starter", {})
    for key in ("repository", "category", "tags", "logo"):
        if key not in settings:
            raise SystemExit(f"pyproject.toml [tool.openhop-starter] is missing {key!r}")
    repository = settings["repository"]
    version = project["version"]
    if manifest["version"] != version:
        raise SystemExit(
            f"openhop-plugin.json version {manifest['version']} != pyproject.toml {version}"
        )

    wheel = args.wheel
    try:  # wheel names carry the normalised version (0.0.1-beta -> 0.0.1b0)
        from packaging.version import Version
        wheel_version = str(Version(version))
    except ImportError:
        wheel_version = version
    expected = f"{project['name'].replace('-', '_')}-{wheel_version}-py3-none-any.whl"
    if wheel.name != expected:
        raise SystemExit(f"wheel filename {wheel.name} != expected {expected}")

    entry = {
        "id": manifest["id"],
        "name": manifest["name"],
        "description": manifest["description"],
        "repository": repository,
        "category": settings["category"],
        "logo": f"https://raw.githubusercontent.com/{repository}/main/{settings['logo']}",
        "distribution": project["name"],
        "source_revision": args.revision or source_revision(),
        "version": version,
        "wheel_url": f"https://github.com/{repository}/releases/download/"
                     f"{args.tag or 'v' + version}/{wheel.name}",
        "sha256": sha256_of(wheel),
        "min_repeater_version": manifest["min_repeater_version"],
        "homepage": project["urls"]["Homepage"],
        "tags": settings["tags"],
    }
    json.dump(entry, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
