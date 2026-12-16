#!/usr/bin/env python3
"""Turn the starter into your plugin: replace every placeholder name, once.

    python scripts/rename.py --id acme.weather --name "Acme Weather" \\
        --repo acme/openhop-weather-plugin [--package acme_weather] \\
        [--dist openhop-acme-weather-plugin] [--script openhop-acme-weather] [--dry-run]

Missing values are derived from --id. The placeholders and their rules are the
table in docs/CONTRACT.md. Stdlib only.

Not touched: .git, virtualenvs, build outputs, binary files, ui/fonts, this
script and docs/CONTRACT.md (the template's own contract, which has to keep
naming the placeholders; delete it if you do not want it).
"""

from __future__ import annotations

import argparse
import keyword
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PH_ID = "starter.example"
PH_PACKAGE = "starter_example"
PH_DIST = "openhop-starter-example-plugin"
PH_SCRIPT = "openhop-starter-example"
PH_NAME = "Starter Example"
PH_REPO = "texasmesh/openhop-plugin-starter"
# The wheel's file name spells the distribution with underscores.
PH_WHEEL = PH_DIST.replace("-", "_")

SKIP_DIRS = {".git", ".venv", "venv", "build", "dist", "node_modules", "__pycache__",
             ".pytest_cache", ".ruff_cache", ".mypy_cache"}
SKIP_SUFFIXES = (".egg-info",)
SKIP_PATHS = {"ui/fonts", "scripts/rename.py", "docs/CONTRACT.md"}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
PACKAGE_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
DIST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
SCRIPT_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$")
NAME_MAX = 40


def derive(plugin_id: str) -> dict[str, str]:
    dashed = re.sub(r"[^a-z0-9]+", "-", plugin_id).strip("-")
    return {
        "package": re.sub(r"[^a-z0-9]", "_", plugin_id),
        "dist": f"openhop-{dashed}-plugin",
        "script": f"openhop-{dashed}",
    }


def validate(values: dict[str, str]) -> list[str]:
    errors = []
    if not ID_RE.match(values["id"]):
        errors.append(f"--id {values['id']!r} must match {ID_RE.pattern}")
    package = values["package"]
    if not PACKAGE_RE.match(package) or keyword.iskeyword(package):
        errors.append(f"--package {package!r} must be a lowercase Python identifier "
                      "(pass --package when the id starts with a digit)")
    if not DIST_RE.match(values["dist"]):
        errors.append(f"--dist {values['dist']!r} is not a valid PEP 508 name")
    if not SCRIPT_RE.match(values["script"]):
        errors.append(f"--script {values['script']!r} must match {SCRIPT_RE.pattern}")
    name = values["name"]
    if not name.strip() or len(name) > NAME_MAX:
        errors.append(f"--name must be 1-{NAME_MAX} characters")
    elif name != name.strip() or '"' in name or "\\" in name or not name.isprintable():
        errors.append("--name must be printable, with no quotes, backslashes or edge spaces "
                      "(it goes into JSON and Python strings)")
    if not REPO_RE.match(values["repo"]):
        errors.append(f"--repo {values['repo']!r} must look like owner/repo")
    return errors


def replacements(values: dict[str, str]) -> dict[str, str]:
    return {
        PH_ID: values["id"],
        PH_PACKAGE: values["package"],
        PH_DIST: values["dist"],
        PH_WHEEL: values["dist"].replace("-", "_").replace(".", "_").lower(),
        PH_SCRIPT: values["script"],
        PH_NAME: values["name"],
        PH_REPO: values["repo"],
    }


def pattern_for(mapping: dict[str, str]) -> re.Pattern[str]:
    # One pass, longest placeholder first: a replacement is never rescanned, and
    # openhop-starter-example-plugin wins over openhop-starter-example.
    keys = sorted(mapping, key=len, reverse=True)
    return re.compile("|".join(re.escape(k) for k in keys))


def text_files(root: Path):
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in SKIP_DIRS or part.endswith(SKIP_SUFFIXES) for part in rel.parts):
            continue
        posix = rel.as_posix()
        if any(posix == s or posix.startswith(s + "/") for s in SKIP_PATHS):
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            yield path, data.decode("utf-8")
        except UnicodeDecodeError:
            continue


def plan(root: Path, mapping: dict[str, str]):
    """Return ([(path, old_text, new_text, hit_count)], package dir to rename or None)."""
    pattern = pattern_for(mapping)
    changes = []
    for path, text in text_files(root):
        new, count = pattern.subn(lambda m: mapping[m.group(0)], text)
        if count:
            changes.append((path, text, new, count))
    package_dir = root / PH_PACKAGE
    return changes, package_dir if package_dir.is_dir() else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--id", required=True, help="plugin id, for example acme.weather")
    parser.add_argument("--name", required=True, help="display name, 40 characters at most")
    parser.add_argument("--repo", required=True, help="GitHub owner/repo")
    parser.add_argument("--package", help="Python package (default: id, non-alphanumerics as _)")
    parser.add_argument("--dist", help="distribution name (default: openhop-<id>-plugin)")
    parser.add_argument("--script", help="console script (default: openhop-<id>)")
    parser.add_argument("--dry-run", action="store_true", help="list the changes, change nothing")
    args = parser.parse_args(argv)

    derived = derive(args.id)
    values = {
        "id": args.id, "name": args.name, "repo": args.repo,
        "package": args.package or derived["package"],
        "dist": args.dist or derived["dist"],
        "script": args.script or derived["script"],
    }
    errors = validate(values)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 2

    mapping = replacements(values)
    changes, package_dir = plan(ROOT, mapping)
    if not changes and package_dir is None:
        print("No placeholders found: this repo looks already renamed. Nothing to do.",
              file=sys.stderr)
        return 1

    verb = "Would change" if args.dry_run else "Changed"
    for path, _old, _new, count in changes:
        print(f"{verb} {path.relative_to(ROOT).as_posix()} ({count} replacement"
              f"{'s' if count != 1 else ''})")
    if package_dir is not None:
        print(f"{'Would rename' if args.dry_run else 'Renamed'} "
              f"{PH_PACKAGE}/ -> {values['package']}/")
    # The template's own self-test checks this script against the template; in a renamed
    # plugin there is nothing left for it to rename, so it would fail that plugin's CI.
    self_test = ROOT / "tests" / "test_rename.py"
    if self_test.exists():
        print(f"{'Would delete' if args.dry_run else 'Deleted'} tests/test_rename.py "
              "(the template's own test)")

    target = ROOT / values["package"]
    if package_dir is not None and values["package"] != PH_PACKAGE and target.exists():
        # Checked before anything is written, so a refusal never leaves a half-renamed repo.
        print(f"error: {target} already exists", file=sys.stderr)
        return 1

    if not args.dry_run:
        for path, _old, new, _count in changes:
            path.write_bytes(new.encode("utf-8"))
        if package_dir is not None and values["package"] != PH_PACKAGE:
            package_dir.rename(target)
        if self_test.exists():
            self_test.unlink()

    print()
    print(f"{'Dry run: nothing was changed. ' if args.dry_run else ''}"
          f"{PH_NAME!r} -> {values['name']!r}; id {values['id']}, package {values['package']}, "
          f"dist {values['dist']}, script {values['script']}, repo {values['repo']}.")
    if not args.dry_run:
        print("""
Next steps:
  1. Set the version:  python scripts/set_version.py 0.1.0
  2. Write README.md and the description in openhop-plugin.json; replace ui/icon.png.
  3. Set category and tags in pyproject.toml [tool.openhop-starter].
  4. pip install -e ".[dev]" && pytest, then python -m build --wheel
  5. Add your changes to CHANGELOG.md, commit, push, and tag vX.Y.Z to release.
  6. Delete docs/CONTRACT.md and this script when you no longer need them.""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
