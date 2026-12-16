"""scripts/make_sbom.py and scripts/make_about.py against tiny local wheels.

No network: the venv step is replaced by a runner that unpacks the wheels into
a directory and runs make_sbom's own inspection snippet over it, so markers,
extras, licenses and RECORD digests go through the real code.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_script", ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


make_sbom = _load("make_sbom")
make_about = _load("make_about")

PLUGIN = "demo-plugin"
MESHKIT_COMMIT = "0ff54bdfc379c6d04b92129197d31db85bcb338a"


def make_wheel(out: Path, name: str, version: str, meta: list[str] | None = None,
               files: dict[str, str] | None = None) -> Path:
    """Write a minimal valid wheel; ``meta`` lines are appended to METADATA."""
    stem = f"{name.replace('-', '_')}-{version}"
    info = f"{stem}.dist-info"
    contents = dict(files or {})
    contents[f"{info}/METADATA"] = "\n".join(
        ["Metadata-Version: 2.4", f"Name: {name}", f"Version: {version}", *(meta or [])]) + "\n"
    contents[f"{info}/WHEEL"] = "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    record = []
    for path, text in contents.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=")
        record.append(f"{path},sha256={digest.decode()},{len(text.encode())}")
    record.append(f"{info}/RECORD,,")
    contents[f"{info}/RECORD"] = "\n".join(record) + "\n"
    path = out / f"{stem}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as zf:
        for name_, text in contents.items():
            zf.writestr(name_, text)
    return path


@pytest.fixture
def wheels(tmp_path: Path) -> dict[str, Path]:
    out = tmp_path / "wheels"
    out.mkdir()
    return {
        PLUGIN: make_wheel(out, PLUGIN, "1.2.3+edge.4", [
            "Summary: A demo plugin",
            "License-Expression: MIT",
            "Project-URL: Homepage, https://github.com/acme/demo-plugin",
            "Requires-Dist: dep-a>=1",
            'Requires-Dist: dep-b; extra == "x"',          # extra not requested
            "Requires-Dist: dep-c[fast]",
        ], {"demo/__init__.py": "", "demo/_vendor/meshkit/__init__.py": "# meshkit\n"}),
        "dep-a": make_wheel(out, "dep-a", "1.0", [
            "License-Expression: Apache-2.0 OR MIT",
            "Home-page: https://dep-a.example.org",
            'Requires-Dist: dep-d; python_version < "3"',  # marker is false
        ], {"dep_a/__init__.py": ""}),
        "dep-c": make_wheel(out, "dep-c", "2.0", [
            "License: BSD",
            'Requires-Dist: dep-d>=1; extra == "fast"',
        ], {"dep_c/__init__.py": ""}),
        "dep-d": make_wheel(out, "dep-d", "3.0", [
            "License: " + "long text\n        " * 3,
            "Classifier: License :: OSI Approved :: MIT License",
            "Project-URL: Source, https://github.com/acme/dep-d",
        ], {"dep_d/__init__.py": ""}),
        "setuptools": make_wheel(out, "setuptools", "80.0", ["License-Expression: MIT"],
                                 {"setuptools/__init__.py": ""}),
    }


def unpacking_runner(wheels: dict[str, Path], site: Path):
    """A runner that "installs" every wheel by unpacking it, then inspects ``site``."""
    def run(wheel: Path, dist_name: str) -> list:
        assert wheel == wheels[PLUGIN]
        for w in wheels.values():
            with zipfile.ZipFile(w) as zf:
                zf.extractall(site)
        return make_sbom.inspect(sys.executable, dist_name, [str(site)])
    return run


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "about").mkdir(parents=True)
    (root / "ui" / "fonts").mkdir(parents=True)
    (root / "demo" / "_vendor" / "meshkit").mkdir(parents=True)
    (root / "demo" / "_vendor" / "meshkit" / "VENDORED.json").write_text(json.dumps(
        {"version": "0.1.0", "source_commit": MESHKIT_COMMIT, "files": {}}))
    (root / "ui" / "fonts" / "OFL.txt").write_text("SIL OPEN FONT LICENSE Version 1.1\n")
    (root / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 demo\n")
    (root / "openhop-plugin.json").write_text(json.dumps({"id": "demo", "name": "Demo"}))
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo-plugin"\nversion = "1.2.3"\n\n'
        '[tool.openhop-starter]\nrepository = "acme/demo-plugin"\n')
    (root / "about" / "about.toml").write_text('''
[plugin]
summary = "Does demo things."
copyright = "Copyright (c) 2026 demo contributors"
license = "MIT"

[[links]]
label = "Source code"
url = "https://github.com/acme/demo-plugin"

[[services]]
name = "Example API"
used_for = "Examples"
terms = "Example terms"

[[egress]]
to = "openHop on this repeater"
what = "GET requests"
when = "Every poll"

[[bundled]]
name = "Michroma"
kind = "font"
license = "OFL-1.1"
url = "https://github.com/googlefonts/Michroma-font"
license_file = "ui/fonts/OFL.txt"
notes = "Display headings"

[[acknowledgements]]
text = "Thanks"

[disclaimer]
text = "Provided as is."
''')
    return root


@pytest.fixture
def sbom(tmp_path, wheels, repo) -> dict:
    return make_sbom.build_sbom(
        wheels[PLUGIN], root=repo, about=make_sbom.load_about(repo / "about" / "about.toml"),
        runner=unpacking_runner(wheels, tmp_path / "site"), stamp="2026-01-02T03:04:05Z")


def by_name(bom: dict) -> dict:
    return {c["name"]: c for c in bom["components"]}


def deps(bom: dict) -> dict:
    return {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}


# --- make_sbom ---------------------------------------------------------------

def test_sbom_essentials(sbom):
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["version"] == 1
    plugin = sbom["metadata"]["component"]
    assert plugin["type"] == "application"
    assert plugin["purl"] == "pkg:pypi/demo-plugin@1.2.3%2Bedge.4"
    assert plugin["licenses"] == [{"expression": "MIT"}]
    assert sbom["serialNumber"] == "urn:uuid:" + str(
        uuid.uuid5(uuid.NAMESPACE_URL, "pkg:pypi/demo-plugin@1.2.3%2Bedge.4"))
    assert sbom["metadata"]["timestamp"] == "2026-01-02T03:04:05Z"
    make_sbom.validate(sbom)


def test_components_skip_tooling_and_add_bundled_and_meshkit(sbom):
    comps = by_name(sbom)
    assert set(comps) == {"dep-a", "dep-c", "dep-d", "meshkit", "Michroma"}
    assert [c["name"] for c in sbom["components"]] == sorted(comps, key=str.lower)
    meshkit = comps["meshkit"]
    assert meshkit["purl"] == f"pkg:github/texasmesh/openhop-meshkit@{MESHKIT_COMMIT}"
    assert meshkit["type"] == "library"
    assert meshkit["licenses"] == [{"expression": "MIT"}]
    assert {"name": "openhop:kind", "value": "vendored-code"} in meshkit["properties"]
    font = comps["Michroma"]
    assert font["type"] == "file"
    assert font["licenses"] == [{"expression": "OFL-1.1"}]
    assert font["purl"] == "pkg:github/googlefonts/michroma-font"
    assert {"name": "openhop:kind", "value": "font"} in font["properties"]


def test_licenses_and_homepages(sbom):
    comps = by_name(sbom)
    assert comps["dep-a"]["licenses"] == [{"expression": "Apache-2.0 OR MIT"}]
    assert comps["dep-c"]["licenses"] == [{"license": {"name": "BSD"}}]
    # Multi-line License text falls through to the classifier.
    assert comps["dep-d"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert comps["dep-a"]["externalReferences"] == [
        {"type": "website", "url": "https://dep-a.example.org"}]
    assert comps["dep-d"]["externalReferences"][0]["url"] == "https://github.com/acme/dep-d"
    assert "externalReferences" not in comps["dep-c"]


def test_dependencies_follow_markers_and_extras(sbom):
    graph = deps(sbom)
    root = "pkg:pypi/demo-plugin@1.2.3%2Bedge.4"
    assert graph[root] == sorted([
        "pkg:pypi/dep-a@1.0", "pkg:pypi/dep-c@2.0",
        f"pkg:github/texasmesh/openhop-meshkit@{MESHKIT_COMMIT}", "bundled:font:michroma"])
    assert graph["pkg:pypi/dep-a@1.0"] == []                     # python_version < "3"
    assert graph["pkg:pypi/dep-c@2.0"] == ["pkg:pypi/dep-d@3.0"]  # via dep-c[fast]
    assert set(graph) == {root} | {c["bom-ref"] for c in sbom["components"]}


def test_record_digest_ignores_installer_files(tmp_path, wheels, repo, sbom):
    digest = by_name(sbom)["dep-a"]["properties"][0]
    assert digest["name"] == "openhop:record-sha256" and len(digest["value"]) == 64
    site = tmp_path / "site"
    record = site / "dep_a-1.0.dist-info" / "RECORD"
    record.write_text(record.read_text() + "dep_a-1.0.dist-info/INSTALLER,sha256=abc,4\n"
                      "dep_a/__pycache__/x.cpython-311.pyc,,\n")
    again = make_sbom.inspect(sys.executable, PLUGIN, [str(site)])
    assert next(d for d in again if d["key"] == "dep-a")["record_sha256"] == digest["value"]


def test_output_is_deterministic(tmp_path, wheels, repo, sbom):
    other = make_sbom.build_sbom(
        wheels[PLUGIN], root=repo, about=make_sbom.load_about(repo / "about" / "about.toml"),
        runner=unpacking_runner(wheels, tmp_path / "site2"), stamp="2026-01-02T03:04:05Z")
    assert json.dumps(other) == json.dumps(sbom)


def test_tooling_kept_when_the_plugin_needs_it(tmp_path, repo):
    out = tmp_path / "w"
    out.mkdir()
    ws = {PLUGIN: make_wheel(out, PLUGIN, "1.0", ["Requires-Dist: setuptools"]),
          "setuptools": make_wheel(out, "setuptools", "80.0")}
    bom = make_sbom.build_sbom(ws[PLUGIN], root=repo, about={},
                               runner=unpacking_runner(ws, tmp_path / "s"))
    assert sorted(by_name(bom)) == ["setuptools"]
    assert "timestamp" not in bom["metadata"]


def test_vendored_meshkit_needs_its_json(tmp_path, wheels, repo):
    (repo / "demo" / "_vendor" / "meshkit" / "VENDORED.json").unlink()
    with pytest.raises(SystemExit, match="VENDORED.json is missing"):
        make_sbom.build_sbom(wheels[PLUGIN], root=repo, about={},
                             runner=unpacking_runner(wheels, tmp_path / "site"))


def test_bad_bundled_kind_is_rejected(tmp_path, wheels, repo):
    with pytest.raises(SystemExit, match="kind"):
        make_sbom.build_sbom(wheels[PLUGIN], root=repo,
                             about={"bundled": [{"name": "X", "kind": "sticker"}]},
                             runner=unpacking_runner(wheels, tmp_path / "site"))


def test_validate_reports_problems(sbom):
    bad = json.loads(json.dumps(sbom))
    bad["serialNumber"] = "nope"
    bad["dependencies"][0]["dependsOn"].append("pkg:pypi/ghost@1")
    bad["components"][0]["licenses"] = [{"license": {}}]
    with pytest.raises(ValueError) as err:
        make_sbom.validate(bad)
    text = str(err.value)
    assert "serialNumber" in text and "ghost" in text and "licenses" in text


@pytest.mark.parametrize("text,spdx", [
    ("MIT", True), ("Apache-2.0", True), ("Apache-2.0 OR MIT", True),
    ("(MIT AND BSD-3-Clause)", True), ("MIT License", False), ("BSD", False),
    ("Apache 2.0", False), ("", False),
])
def test_looks_spdx(text, spdx):
    assert make_sbom.looks_spdx(text) is spdx


def test_timestamp_from_source_date_epoch(monkeypatch, tmp_path):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    assert make_sbom.timestamp(tmp_path) == "1970-01-01T00:00:00Z"


# --- make_about --------------------------------------------------------------

KEYS = ["schema", "name", "id", "version", "repository", "summary", "copyright", "license",
        "links", "services", "egress", "software", "license_texts", "acknowledgements",
        "disclaimer", "sbom"]


def test_about_matches_the_schema(repo, sbom):
    about = make_about.build_about(root=repo, sbom=sbom)
    assert list(about) == KEYS
    assert about["schema"] == 1
    assert (about["name"], about["id"], about["version"]) == ("Demo", "demo", "1.2.3+edge.4")
    assert about["repository"] == "acme/demo-plugin"
    assert about["license"] == {"spdx": "MIT", "text": "MIT License\n\nCopyright (c) 2026 demo\n"}
    assert about["services"] == [{"name": "Example API", "used_for": "Examples",
                                  "terms": "Example terms", "url": ""}]
    assert about["acknowledgements"] == [{"text": "Thanks", "url": ""}]
    assert about["license_texts"] == [{"name": "Michroma",
                                       "text": "SIL OPEN FONT LICENSE Version 1.1\n"}]
    assert about["disclaimer"] == "Provided as is."
    assert about["sbom"] == {
        "format": "CycloneDX 1.5", "components": 5,
        "url": "https://github.com/acme/demo-plugin/releases/download/v1.2.3+edge.4/sbom.cdx.json"}
    software = {s["name"]: s for s in about["software"]}
    assert software["meshkit"]["kind"] == "vendored-code"
    assert software["Michroma"] == {"name": "Michroma", "version": "", "license": "OFL-1.1",
                                    "url": "https://github.com/googlefonts/Michroma-font",
                                    "kind": "font", "notes": "Display headings"}
    assert software["dep-d"]["license"] == "MIT"
    assert software["dep-a"]["kind"] == "library"


def test_about_sbom_url_uses_the_release_tag(repo, sbom):
    about = make_about.build_about(root=repo, sbom=sbom, tag="edge")
    assert about["sbom"]["url"].endswith("/releases/download/edge/sbom.cdx.json")


def test_about_needs_about_toml(repo, sbom):
    (repo / "about" / "about.toml").unlink()
    with pytest.raises(SystemExit, match="about.toml is missing"):
        make_about.build_about(root=repo, sbom=sbom)


def test_about_rejects_a_missing_required_field(repo, sbom):
    path = repo / "about" / "about.toml"
    path.write_text(path.read_text().replace('when = "Every poll"\n', ""))
    with pytest.raises(SystemExit, match=r"\[\[egress\]\] #1.when"):
        make_about.build_about(root=repo, sbom=sbom)


def test_about_license_file_must_stay_in_the_repo(repo, sbom):
    path = repo / "about" / "about.toml"
    path.write_text(path.read_text().replace("ui/fonts/OFL.txt", "../../etc/passwd"))
    with pytest.raises(SystemExit, match="license_file"):
        make_about.build_about(root=repo, sbom=sbom)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def test_check_ignores_version_and_url_but_not_dependencies(repo, sbom, capsys):
    out = repo / "ui" / "about.json"
    sbom_file = repo / "sbom.json"
    sbom_file.write_text(json.dumps(sbom))
    _git(repo, "init", "-q")
    argv = ["--root", str(repo), "--sbom", str(sbom_file), "--out", str(out)]
    assert make_about.main(argv) == 0

    assert make_about.main(["--root", str(repo), "--check", str(out)]) == 1
    assert "is not committed" in capsys.readouterr().out

    _git(repo, "add", "ui/about.json")
    _git(repo, "commit", "-q", "-m", "about")
    sbom["metadata"]["component"]["version"] = "9.9.9"
    sbom_file.write_text(json.dumps(sbom))
    assert make_about.main(argv + ["--tag", "edge"]) == 0
    assert make_about.main(["--root", str(repo), "--check", str(out)]) == 0

    sbom["components"] = sbom["components"][1:]
    sbom_file.write_text(json.dumps(sbom))
    assert make_about.main(argv) == 0
    assert make_about.main(["--root", str(repo), "--check", str(out)]) == 1
    assert "is out of date" in capsys.readouterr().out
