#!/usr/bin/env python3
"""Fail if a file under ui/ is missing from the built wheel.

    python scripts/check_wheel_ui.py dist/<name>-1.0.0-py3-none-any.whl

pyproject's [tool.setuptools.data-files] lists the UI files explicitly, so a new
file or subdirectory is silently left out until it gets a line there. The
plugin id (and so the install path) comes from openhop-plugin.json.
"""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_wheel_ui.py <wheel>")
    plugin_id = json.loads((ROOT / "openhop-plugin.json").read_text(encoding="utf-8"))["id"]
    dest = f"share/openhop/plugins/{plugin_id}/ui/"
    with zipfile.ZipFile(sys.argv[1]) as zf:
        shipped = {n.split(dest, 1)[1] for n in zf.namelist() if dest in n}
    wanted = {
        p.relative_to(ROOT / "ui").as_posix()
        for p in (ROOT / "ui").rglob("*")
        if p.is_file() and not p.name.startswith(".") and "__pycache__" not in p.parts
    }
    missing = sorted(wanted - shipped)
    if missing:
        for rel in missing:
            print(f"::error::ui/{rel} is not in the wheel; add it to [tool.setuptools.data-files]")
        return 1
    print(f"all {len(wanted)} ui/ files are in the wheel")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
