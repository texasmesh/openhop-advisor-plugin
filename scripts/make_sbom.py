#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM for a built plugin wheel.

    python scripts/make_sbom.py dist/<name>-1.0.0-py3-none-any.whl --out dist/sbom.cdx.json

Installs the wheel (runtime dependencies only) into a throwaway venv and reads
every installed distribution's metadata with that venv's own python, so
environment markers are evaluated the way the plugin's own install would
evaluate them. Python versions and platforms can differ in which dependencies
they pull in; CI's run (Python 3.11 on Linux) is the one that gets published.

Components: every installed distribution except pip, setuptools and wheel
(unless the plugin really depends on them), every [[bundled]] entry of
about/about.toml, and vendored meshkit (from <pkg>/_vendor/meshkit/VENDORED.json
for every package the wheel ships it in). Dependencies come from each
distribution's Requires-Dist, following extras from the plugin down.

The output is deterministic: sorted, a serialNumber derived from the plugin's
name and version, and metadata.timestamp from SOURCE_DATE_EPOCH, else the
commit time of HEAD (left out when neither is available). Stdlib only.
"""

from __future__ import annotations

import argparse
import email.parser
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]

SPEC_VERSION = "1.5"
# Installed by venv/ensurepip, not by the plugin; left out unless the plugin needs them.
TOOLING = {"pip", "setuptools", "wheel"}
KIND_PROP = "openhop:kind"
MESHKIT_URL = "https://github.com/texasmesh/openhop-meshkit"
VENDORED_RE = re.compile(r"^(?P<dir>(?:[^/]+/)+_vendor/meshkit)/")
# CycloneDX component type for each about.toml [[bundled]] kind.
BUNDLED_TYPES = {"vendored-code": "library", "font": "file", "artwork": "file", "data": "data"}
COMPONENT_TYPES = {"application", "framework", "library", "container", "platform",
                   "operating-system", "device", "device-driver", "firmware", "file",
                   "machine-learning-model", "data"}

# Trove license classifiers (the last segment) with an unambiguous SPDX id.
CLASSIFIER_SPDX = {
    "MIT License": "MIT",
    "MIT No Attribution License (MIT-0)": "MIT-0",
    "Apache Software License": "Apache-2.0",
    "ISC License (ISCL)": "ISC",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "GNU Affero General Public License v3": "AGPL-3.0-only",
    "Python Software Foundation License": "PSF-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
    "Boost Software License 1.0 (BSL-1.0)": "BSL-1.0",
    "Eclipse Public License 2.0 (EPL-2.0)": "EPL-2.0",
    "Universal Permissive License (UPL)": "UPL-1.0",
    "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "SIL Open Font License 1.1 (OFL-1.1)": "OFL-1.1",
    "zlib/libpng License": "Zlib",
}
SPDX_BARE_IDS = {"MIT", "ISC", "Unlicense", "Zlib", "0BSD", "WTFPL", "Beerware"}

# Run with the venv's python (-I): prints the installed distributions as JSON.
# argv[1] is the plugin's distribution name; argv[2:], if given, the directories
# to read (default: the interpreter's own sys.path).
INSPECT = r'''
import csv, hashlib, io, json, os, re, sys, sysconfig
from importlib import metadata
try:
    from pip._vendor.packaging.requirements import Requirement
except ImportError:
    from packaging.requirements import Requirement

def canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()

root = canon(sys.argv[1])
paths = sys.argv[2:] or None
scripts = os.path.realpath(sysconfig.get_path("scripts"))
INSTALLER_OWNED = {"INSTALLER", "REQUESTED", "direct_url.json", "RECORD"}

def record_sha256(dist):
    # RECORD minus what the installer writes (its own files, launchers in bin/
    # whose shebang holds the venv path, unhashed .pyc rows), so the digest
    # depends only on the distribution.
    base = str(dist.locate_file(""))
    rows = []
    for row in csv.reader(io.StringIO(dist.read_text("RECORD") or "")):
        if len(row) < 2 or not row[0] or not row[1]:
            continue
        head, _, leaf = row[0].rpartition("/")
        if head.endswith(".dist-info") and leaf in INSTALLER_OWNED:
            continue
        full = os.path.realpath(os.path.join(base, row[0]))
        if full == scripts or full.startswith(scripts + os.sep):
            continue
        rows.append(row[0] + "," + row[1])
    return hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest() if rows else ""

found = {}
for dist in metadata.distributions(path=paths) if paths else metadata.distributions():
    name = dist.metadata["Name"]
    if name:
        found.setdefault(canon(name), dist)

extras = {n: set() for n in found}
edges = {n: set() for n in found}
done = {}
queue = [root] + sorted(n for n in found if n != root)
while queue:
    n = queue.pop(0)
    if n not in found or done.get(n) == extras[n]:
        continue
    done[n] = set(extras[n])
    envs = [{"extra": e} for e in [""] + sorted(extras[n])]
    for spec in found[n].requires or []:
        req = Requirement(spec)
        target = canon(req.name)
        if target not in found:
            continue
        if req.marker is not None and not any(req.marker.evaluate(e) for e in envs):
            continue
        edges[n].add(target)
        if not set(req.extras) <= extras[target]:
            extras[target] |= set(req.extras)
            queue.append(target)

reach, todo = set(), [root]
while todo:
    n = todo.pop()
    if n in found and n not in reach:
        reach.add(n)
        todo.extend(edges[n])

out = []
for n in sorted(found):
    md = found[n].metadata
    out.append({
        "key": n,
        "name": md["Name"],
        "version": md["Version"],
        "summary": md.get("Summary") or "",
        "license_expression": md.get("License-Expression") or "",
        "license": md.get("License") or "",
        "classifiers": sorted(c for c in md.get_all("Classifier") or []
                              if c.startswith("License ::")),
        "home_page": md.get("Home-page") or "",
        "project_urls": md.get_all("Project-URL") or [],
        "record_sha256": record_sha256(found[n]),
        "requires": sorted(edges[n]),
        "reachable": n in reach,
    })
print(json.dumps(out))
'''

Runner = Callable[[Path, str], list]


def canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pypi_purl(name: str, version: str) -> str:
    return f"pkg:pypi/{canon(name)}@{quote(version, safe='.-_~')}"


def inspect(python: str, dist_name: str, paths: list[str] | None = None) -> list:
    """Run INSPECT with ``python``; return its list of installed distributions."""
    proc = subprocess.run([python, "-I", "-c", INSPECT, dist_name, *(paths or [])],
                          capture_output=True, text=True, check=False,
                          cwd=tempfile.gettempdir())
    if proc.returncode != 0:
        raise SystemExit(f"inspecting the venv failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


def install_and_inspect(wheel: Path, dist_name: str) -> list:
    """The default runner: a throwaway venv with ``wheel`` and its runtime dependencies."""
    with tempfile.TemporaryDirectory(prefix="make-sbom-") as tmp:
        # -I and cwd=tmp: an empty PYTHONPATH entry or the repo's *.egg-info in the
        # working directory would otherwise make pip think the plugin is installed.
        venv = Path(tmp) / "venv"
        subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)], check=True, cwd=tmp)
        bindir = "Scripts" if os.name == "nt" else "bin"
        python = str(venv / bindir / ("python.exe" if os.name == "nt" else "python"))
        subprocess.run([python, "-I", "-m", "pip", "install", "--disable-pip-version-check",
                        "--no-input", "--no-compile", "--quiet", str(wheel.resolve())],
                       check=True, cwd=tmp)
        return inspect(python, dist_name)


def wheel_metadata(wheel: Path) -> tuple[str, str, list[str]]:
    """(name, version, every file name) from the wheel itself."""
    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
        meta = [n for n in names if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
        if len(meta) != 1:
            raise SystemExit(f"{wheel}: expected one .dist-info/METADATA, found {len(meta)}")
        msg = email.parser.HeaderParser().parsestr(zf.read(meta[0]).decode("utf-8"))
    return msg["Name"], msg["Version"], names


def looks_spdx(text: str) -> bool:
    """True for an SPDX license id or expression ("MIT", "Apache-2.0 OR MIT")."""
    words = [t for t in re.findall(r"[()]|[^\s()]+", text) if t not in ("(", ")")]
    ids, ops = words[0::2], words[1::2]
    if len(words) % 2 == 0 or any(op not in ("AND", "OR", "WITH") for op in ops):
        return False
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]*", t) for t in ids):
        return False
    return len(ids) > 1 or "-" in ids[0] or ids[0] in SPDX_BARE_IDS


def licenses_for(text: str) -> list:
    text = text.strip()
    if looks_spdx(text):
        return [{"expression": text}]
    return [{"license": {"name": text}}]


def dist_licenses(d: dict) -> list:
    """License-Expression, else a one-line License, else the license classifiers."""
    if d["license_expression"].strip():
        return licenses_for(d["license_expression"])
    lic = d["license"].strip()
    if lic and lic.upper() != "UNKNOWN" and "\n" not in lic and len(lic) <= 100:
        return licenses_for(lic)
    out = []
    for c in d["classifiers"]:
        tail = c.split(" :: ")[-1]
        spdx = CLASSIFIER_SPDX.get(tail)
        out.append({"license": {"id": spdx} if spdx else {"name": tail}})
    return out


def homepage(d: dict) -> str:
    urls = {}
    for entry in d["project_urls"]:
        label, _, url = entry.partition(",")
        urls.setdefault(re.sub(r"[^a-z]", "", label.lower()), url.strip())
    for label in ("homepage", "home", "source", "sourcecode", "repository", "code",
                  "documentation"):
        if urls.get(label, "").startswith(("https://", "http://")):
            return urls[label]
    if d["home_page"].startswith(("https://", "http://")):
        return d["home_page"]
    return next((u for u in urls.values() if u.startswith(("https://", "http://"))), "")


def github_purl(url: str, version: str) -> str:
    m = re.fullmatch(r"https://github\.com/([^/]+)/([^/#?]+?)(?:\.git)?/?", url or "")
    if not m:
        return ""
    purl = f"pkg:github/{m.group(1).lower()}/{m.group(2).lower()}"
    return f"{purl}@{quote(version, safe='.-_~')}" if version else purl


def bundled_components(about: dict) -> list:
    comps = []
    for item in about.get("bundled", []):
        name, kind = item.get("name", ""), item.get("kind", "")
        if not name or kind not in BUNDLED_TYPES:
            raise SystemExit(f"about.toml [[bundled]] {name!r}: needs a name and a kind "
                             f"({' | '.join(BUNDLED_TYPES)})")
        version = str(item.get("version", ""))
        comp = {"type": BUNDLED_TYPES[kind],
                "bom-ref": f"bundled:{kind}:{canon(name)}",
                "name": name}
        if version:
            comp["version"] = version
        purl = github_purl(item.get("url", ""), version)
        if purl:
            comp["purl"] = purl
        if item.get("notes"):
            comp["description"] = item["notes"]
        if item.get("license"):
            comp["licenses"] = licenses_for(item["license"])
        if item.get("url"):
            comp["externalReferences"] = [{"type": "website", "url": item["url"]}]
        comp["properties"] = [{"name": KIND_PROP, "value": kind}]
        comps.append(comp)
    return comps


def vendored_components(names: list[str], root: Path) -> list:
    """Vendored meshkit, for each directory the wheel ships it in.

    VENDORED.json usually isn't package data, so it is read from the same
    directory in the source tree when the wheel doesn't carry it."""
    dirs = sorted({m.group("dir") for n in names if (m := VENDORED_RE.match(n))})
    comps = {}
    for d in dirs:
        src = root / d / "VENDORED.json"
        if not src.is_file():
            raise SystemExit(f"the wheel ships {d}/ but {src} is missing")
        info = json.loads(src.read_text(encoding="utf-8"))
        commit, version = info.get("source_commit", ""), str(info.get("version", ""))
        if not re.fullmatch(r"[0-9a-f]{7,40}", commit) or not version:
            raise SystemExit(f"{src}: needs a version and a source_commit")
        url = info.get("url", MESHKIT_URL)
        purl = f"pkg:github/texasmesh/openhop-meshkit@{commit}"
        comp = comps.setdefault(purl, {
            "type": "library",
            "bom-ref": purl,
            "name": info.get("name", "meshkit"),
            "version": version,
            "purl": purl,
            "licenses": licenses_for(info.get("license", "MIT")),
            "externalReferences": [{"type": "website", "url": url}],
            "properties": [{"name": KIND_PROP, "value": "vendored-code"}],
        })
        comp["properties"].append({"name": "openhop:vendored-at", "value": d})
    return list(comps.values())


def timestamp(root: Path) -> str | None:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not epoch:
        proc = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%ct"],
                              capture_output=True, text=True, check=False)
        epoch = proc.stdout.strip() if proc.returncode == 0 else ""
    if not epoch.isdigit():
        return None
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_about(path: Path) -> dict:
    if not path.is_file():
        return {}
    with path.open("rb") as fh:
        return tomllib.load(fh)


def build_sbom(wheel: Path, *, root: Path = ROOT, about: dict | None = None,
               runner: Runner = install_and_inspect, stamp: str | None = None) -> dict:
    name, version, names = wheel_metadata(wheel)
    dists = runner(wheel, name)
    by_key = {d["key"]: d for d in dists}
    root_key = canon(name)
    if root_key not in by_key:
        raise SystemExit(f"{name} is not among the installed distributions")

    keep = {d["key"] for d in dists
            if d["key"] != root_key and (d["key"] not in TOOLING or d["reachable"])}
    refs = {d["key"]: pypi_purl(d["name"], d["version"]) for d in dists}

    components = []
    for key in keep:
        d = by_key[key]
        comp = {"type": "library", "bom-ref": refs[key], "name": d["name"],
                "version": d["version"], "purl": refs[key]}
        if d["summary"]:
            comp["description"] = d["summary"]
        lic = dist_licenses(d)
        if lic:
            comp["licenses"] = lic
        if d["record_sha256"]:
            comp["properties"] = [{"name": "openhop:record-sha256", "value": d["record_sha256"]}]
        url = homepage(d)
        if url:
            comp["externalReferences"] = [{"type": "website", "url": url}]
        components.append(comp)
    extra = bundled_components(about or {}) + vendored_components(names, root)
    components += extra
    components.sort(key=lambda c: (c["name"].lower(), c.get("version", ""), c["bom-ref"]))

    dependencies = [{"ref": refs[root_key],
                     "dependsOn": sorted({refs[t] for t in by_key[root_key]["requires"]
                                          if t in keep} | {c["bom-ref"] for c in extra})}]
    key_of = {refs[k]: k for k in keep}
    for c in components:
        key = key_of.get(c["bom-ref"])
        deps = sorted({refs[t] for t in by_key[key]["requires"] if t in keep}) if key else []
        dependencies.append({"ref": c["bom-ref"], "dependsOn": deps})
    dependencies.sort(key=lambda d: d["ref"])

    rd = by_key[root_key]
    plugin = {"type": "application", "bom-ref": refs[root_key], "name": rd["name"],
              "version": rd["version"], "purl": refs[root_key]}
    if rd["summary"]:
        plugin["description"] = rd["summary"]
    lic = dist_licenses(rd)
    if lic:
        plugin["licenses"] = lic
    url = homepage(rd)
    if url:
        plugin["externalReferences"] = [{"type": "website", "url": url}]

    metadata = {}
    if stamp:
        metadata["timestamp"] = stamp
    metadata["tools"] = {"components": [{"type": "application", "name": "make_sbom.py"}]}
    metadata["component"] = plugin

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, pypi_purl(name, version))),
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }
    validate(bom)
    return bom


def _check_licenses(where: str, lic, errors: list) -> None:
    if not isinstance(lic, list) or not lic:
        errors.append(f"{where}.licenses must be a non-empty list")
        return
    exprs = [x for x in lic if isinstance(x, dict) and "expression" in x]
    if exprs and len(lic) != 1:
        errors.append(f"{where}.licenses: an expression must be the only entry")
    for x in lic:
        if isinstance(x, dict) and isinstance(x.get("expression"), str) and x["expression"]:
            continue
        inner = x.get("license") if isinstance(x, dict) else None
        if not isinstance(inner, dict) or len([k for k in ("id", "name") if inner.get(k)]) != 1:
            errors.append(f"{where}.licenses: each entry needs an expression, or a license "
                          "with exactly one of id or name")


def _check_component(where: str, c, errors: list) -> None:
    if not isinstance(c, dict):
        errors.append(f"{where} must be an object")
        return
    if c.get("type") not in COMPONENT_TYPES:
        errors.append(f"{where}.type {c.get('type')!r} is not a CycloneDX component type")
    if not isinstance(c.get("name"), str) or not c["name"]:
        errors.append(f"{where}.name is required")
    if not isinstance(c.get("bom-ref"), str) or not c["bom-ref"]:
        errors.append(f"{where}.bom-ref is required")
    if "purl" in c and not re.fullmatch(r"pkg:[a-z0-9.+-]+/\S+", str(c["purl"])):
        errors.append(f"{where}.purl {c['purl']!r} is not a purl")
    if "licenses" in c:
        _check_licenses(where, c["licenses"], errors)
    for i, ref in enumerate(c.get("externalReferences", [])):
        if not (isinstance(ref, dict) and ref.get("type") and ref.get("url")):
            errors.append(f"{where}.externalReferences[{i}] needs a type and a url")
    for i, prop in enumerate(c.get("properties", [])):
        if not (isinstance(prop, dict) and isinstance(prop.get("name"), str)):
            errors.append(f"{where}.properties[{i}] needs a name")


def validate(bom: dict) -> None:
    """Check the CycloneDX 1.5 essentials; raise ValueError listing every problem."""
    errors: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'")
    if bom.get("specVersion") != SPEC_VERSION:
        errors.append(f"specVersion must be '{SPEC_VERSION}'")
    if not re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        str(bom.get("serialNumber", ""))):
        errors.append("serialNumber must be a urn:uuid")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        errors.append("version must be an integer >= 1")
    meta = bom.get("metadata", {})
    ts = meta.get("timestamp")
    if ts is not None and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(ts)):
        errors.append("metadata.timestamp must be an ISO 8601 date-time")
    _check_component("metadata.component", meta.get("component"), errors)
    comps = bom.get("components")
    if not isinstance(comps, list):
        errors.append("components must be a list")
        comps = []
    refs = [meta.get("component", {}).get("bom-ref")]
    for i, c in enumerate(comps):
        _check_component(f"components[{i}]", c, errors)
        if isinstance(c, dict):
            refs.append(c.get("bom-ref"))
    if len(refs) != len(set(refs)):
        errors.append("bom-refs must be unique")
    deps = bom.get("dependencies")
    if not isinstance(deps, list):
        errors.append("dependencies must be a list")
        deps = []
    seen = set()
    for i, d in enumerate(deps):
        if not isinstance(d, dict) or d.get("ref") not in refs:
            errors.append(f"dependencies[{i}].ref is not a bom-ref")
            continue
        if d["ref"] in seen:
            errors.append(f"dependencies[{i}]: {d['ref']} is listed twice")
        seen.add(d["ref"])
        for target in d.get("dependsOn", []):
            if target not in refs:
                errors.append(f"dependencies[{i}].dependsOn: {target} is not a bom-ref")
    if errors:
        raise ValueError("invalid CycloneDX 1.5 SBOM:\n  " + "\n  ".join(errors))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--out", type=Path, default=Path("sbom.cdx.json"))
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="the plugin's source tree (default: this script's repo)")
    parser.add_argument("--about", type=Path,
                        help="about.toml with [[bundled]] items (default: <root>/about/about.toml, "
                             "skipped when missing)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    about = load_about(args.about or root / "about" / "about.toml")
    bom = build_sbom(args.wheel, root=root, about=about, stamp=timestamp(root))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out}: {len(bom['components'])} components")
    for c in bom["components"]:
        print(f"  {c['name']} {c.get('version', '')}".rstrip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
