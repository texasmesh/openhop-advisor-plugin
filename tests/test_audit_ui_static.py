"""Audit addition (1.0.0 readiness): A6 is a static property of ui/, checked by
scripts/check_password_use.py, which no other test runs. Running it here keeps a UI edit from
silently breaking it (password read in one place only, autocomplete/manager-ignore attributes,
cleared in a finally and when the tab is hidden, no console output)."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_a6_password_field_static_checks_pass():
    script = ROOT / "scripts" / "check_password_use.py"
    done = subprocess.run([sys.executable, "-I", str(script)], capture_output=True, text=True,
                          timeout=30, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "OK: all checks passed" in done.stdout
    assert "FAIL" not in done.stdout


def test_the_password_variable_name_appears_in_only_the_one_ui_file():
    hits = [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "ui").rglob("*.js"))
            if "pwInput" in p.read_text(encoding="utf-8")]
    assert hits == ["ui/js/review.js"]
