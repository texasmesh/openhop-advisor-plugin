#!/usr/bin/env python3
"""Generate ui/about.json, the data behind the plugin page's About tab.

    python scripts/make_about.py --sbom dist/sbom.cdx.json --out ui/about.json [--tag v1.2.0]
    python scripts/make_about.py --check ui/about.json

Merges about/about.toml, the plugin's name and id (openhop-plugin.json), its
version (the SBOM's, so an edge build shows its edge version), the LICENSE text,
the shipped license texts of [[bundled]] items, and a summary of the SBOM
(scripts/make_sbom.py). The contract and the schema are in docs/ABOUT.md.

--tag names the release the SBOM is attached to (default v<version>); CI passes
"edge" for the rolling build. --check compares a freshly generated file with
the copy committed at HEAD and fails if they differ in anything but version and
sbom.url, so a dependency change is noticed and committed.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCHEMA = 1
KIND_PROP = "openhop:kind"
KINDS = {"library", "vendored-code", "font", "artwork", "data"}
# about.toml arrays of tables: (required fields, optional fields).
TABLES = {
    "links": (("label", "url"), ()),
    "services": (("name", "used_for", "terms"), ("url",)),
    "egress": (("to", "what", "when"), ()),
    "acknowledgements": (("text",), ("url",)),
}


def load_toml(path: Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def _text(where: str, value, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise SystemExit(f"about.toml: {where} must be a non-empty string")
    return value.strip()


def _warn_url(where: str, url: str) -> None:
    if url and not url.startswith("https://"):
        print(f"::warning::about.toml: {where} {url!r} is not https; the About tab won't link it")


def repository(pyproject: dict) -> str:
    """owner/repo from [tool.openhop-starter], else from a github.com project URL."""
    repo = pyproject.get("tool", {}).get("openhop-starter", {}).get("repository", "")
    if repo:
        return repo
    for url in pyproject.get("project", {}).get("urls", {}).values():
        m = re.fullmatch(r"https://github\.com/([^/]+/[^/#?]+?)(?:\.git)?/?", url)
        if m:
            return m.group(1)
    raise SystemExit("pyproject.toml: no [tool.openhop-starter] repository or github.com URL")


def rows(about: dict, key: str) -> list:
    required, optional = TABLES[key]
    out = []
    for i, item in enumerate(about.get(key, [])):
        where = f"[[{key}]] #{i + 1}"
        row = {f: _text(f"{where}.{f}", item.get(f)) for f in required}
        row.update({f: _text(f"{where}.{f}", item.get(f), required=False) for f in optional})
        _warn_url(f"{where}.url", row.get("url", ""))
        out.append(row)
    return out


def license_string(licenses: list) -> str:
    parts = []
    for entry in licenses or []:
        if "expression" in entry:
            parts.append(entry["expression"])
        else:
            lic = entry.get("license", {})
            parts.append(lic.get("id") or lic.get("name") or "")
    return " OR ".join(p for p in parts if p)


def software(sbom: dict) -> list:
    out = []
    for c in sbom.get("components", []):
        props = {p.get("name"): p.get("value") for p in c.get("properties", [])}
        kind = props.get(KIND_PROP) or "library"
        if kind not in KINDS:
            raise SystemExit(f"SBOM component {c.get('name')!r}: unknown kind {kind!r}")
        url = next((r["url"] for r in c.get("externalReferences", [])
                    if r.get("type") == "website"), "")
        out.append({
            "name": c["name"],
            "version": c.get("version", ""),
            "license": license_string(c.get("licenses", [])),
            "url": url,
            "kind": kind,
            "notes": c.get("description", ""),
        })
    return out


def build_about(*, root: Path, sbom: dict, tag: str = "") -> dict:
    about_path = root / "about" / "about.toml"
    if not about_path.is_file():
        raise SystemExit(f"{about_path} is missing (see docs/ABOUT.md)")
    about = load_toml(about_path)
    pyproject = load_toml(root / "pyproject.toml")
    manifest = json.loads((root / "openhop-plugin.json").read_text(encoding="utf-8"))
    license_file = root / "LICENSE"
    if not license_file.is_file():
        raise SystemExit(f"{license_file} is missing")

    version = sbom.get("metadata", {}).get("component", {}).get("version", "")
    if not version:
        raise SystemExit("the SBOM has no metadata.component.version")
    repo = repository(pyproject)
    plugin = about.get("plugin", {})

    out: dict = {
        "schema": SCHEMA,
        "name": manifest["name"],
        "id": manifest["id"],
        "version": version,
        "repository": repo,
        "summary": _text("[plugin].summary", plugin.get("summary")),
        "copyright": _text("[plugin].copyright", plugin.get("copyright")),
        "license": {"spdx": _text("[plugin].license", plugin.get("license")),
                    "text": license_file.read_text(encoding="utf-8")},
    }
    out["links"] = rows(about, "links")
    out["services"] = rows(about, "services")
    out["egress"] = rows(about, "egress")
    out["software"] = software(sbom)
    out["license_texts"] = license_texts(root, about)
    out["acknowledgements"] = rows(about, "acknowledgements")
    out["disclaimer"] = _text("[disclaimer].text", about.get("disclaimer", {}).get("text"))
    out["sbom"] = {
        "format": f"CycloneDX {sbom.get('specVersion', '')}".strip(),
        "components": len(sbom.get("components", [])),
        "url": f"https://github.com/{repo}/releases/download/{tag or 'v' + version}"
               "/sbom.cdx.json",
    }
    return out


def license_texts(root: Path, about: dict) -> list:
    out = []
    for i, item in enumerate(about.get("bundled", [])):
        _warn_url(f"[[bundled]] #{i + 1}.url", item.get("url", ""))
        rel = item.get("license_file")
        if not rel:
            continue
        path = (root / rel).resolve()
        if root.resolve() not in path.parents or not path.is_file():
            raise SystemExit(f"about.toml: [[bundled]] {item.get('name')!r} license_file "
                             f"{rel!r} is not a file in the repo")
        out.append({"name": item.get("name", rel), "text": path.read_text(encoding="utf-8")})
    return out


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def comparable(data: dict) -> dict:
    """``data`` without the fields that change on every release."""
    data = json.loads(json.dumps(data))
    data.pop("version", None)
    if isinstance(data.get("sbom"), dict):
        data["sbom"].pop("url", None)
    return data


def check(root: Path, path: Path) -> int:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    proc = subprocess.run(["git", "-C", str(root), "show", f"HEAD:{rel}"],
                          capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print(f"::error::{rel} is not committed; run scripts/make_about.py and commit it")
        return 1
    fresh = comparable(json.loads(path.read_text(encoding="utf-8")))
    committed = comparable(json.loads(proc.stdout))
    if fresh == committed:
        print(f"{rel} matches the committed copy (apart from version and sbom.url)")
        return 0
    diff = difflib.unified_diff(dumps(committed).splitlines(), dumps(fresh).splitlines(),
                                f"{rel} (committed)", f"{rel} (generated)", lineterm="")
    print("\n".join(diff))
    print(f"::error::{rel} is out of date (a dependency, about/about.toml or a license "
          "changed); run scripts/make_sbom.py and scripts/make_about.py and commit it")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--sbom", type=Path, help="sbom.cdx.json from scripts/make_sbom.py")
    parser.add_argument("--out", type=Path, default=ROOT / "ui" / "about.json")
    parser.add_argument("--tag", default="", help="release tag the SBOM is attached to")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--check", type=Path, metavar="ABOUT_JSON",
                        help="compare with the committed copy instead of generating")
    args = parser.parse_args(argv)
    if args.check:
        return check(args.root, args.check)
    if not args.sbom:
        parser.error("--sbom is required")
    sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    data = build_about(root=args.root, sbom=sbom, tag=args.tag)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(dumps(data), encoding="utf-8")
    print(f"wrote {args.out}: {data['name']} {data['version']}, "
          f"{data['sbom']['components']} SBOM components")
    return 0


if __name__ == "__main__":
    sys.exit(main())
