"""The Security workflow's safety rules (.github/workflows/security.yml).

GitHub Actions can't run offline, so these tests read the workflow file and
check the rules it depends on: only the upload job can write to code scanning,
the scanner never holds a token on its SARIF path, the download retry targets
the same artifact and only runs when the first attempt failed, and every
zizmor run audits everything strictly.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = yaml.safe_load((ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8"))
JOBS = WF["jobs"]


def steps(job: str) -> list[dict]:
    return JOBS[job]["steps"]


def run_lines(job: str) -> str:
    return "\n".join(s.get("run", "") for s in steps(job))


def uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(action + "@")


def test_workflow_default_has_no_permissions():
    assert WF["permissions"] == {}


def test_only_the_upload_job_can_write_security_events():
    writers = [name for name, job in JOBS.items()
               if (job.get("permissions") or {}).get("security-events") == "write"]
    assert writers == ["zizmor-upload"]
    assert not any(uses(s, "github/codeql-action/upload-sarif")
                   for name in JOBS if name != "zizmor-upload" for s in steps(name))


def test_the_upload_job_runs_no_scanner():
    assert "zizmor" not in run_lines("zizmor-upload").replace("zizmor-sarif", "")


def test_the_scan_job_holds_no_token_and_writes_sarif_outside_the_checkout():
    for s in steps("zizmor"):
        assert "GH_TOKEN" not in (s.get("env") or {})
        assert "github.token" not in str(s)
    assert '"${RUNNER_TEMP}/zizmor-sarif"' in run_lines("zizmor")
    assert "rm -rf" in run_lines("zizmor")              # a fresh directory every run
    (art,) = [s for s in steps("zizmor") if uses(s, "actions/upload-artifact")]
    assert art["with"]["path"].startswith("${{ runner.temp }}/")
    assert art["with"]["overwrite"] is True              # full re-runs upload again


def test_download_retry_runs_only_after_a_failed_first_attempt():
    st = steps("zizmor-upload")
    (first,) = [s for s in st if s.get("id") == "fetch"]
    assert first["continue-on-error"] is True
    retries = [s for s in st if uses(s, "actions/download-artifact") and s is not first]
    assert len(retries) == 1
    (retry,) = retries
    assert retry["if"] == "steps.fetch.outcome == 'failure'"
    assert retry["with"] == first["with"]                # same artifact, same place
    assert retry.get("continue-on-error") in (None, False)   # a second failure fails the job
    (wait,) = [s for s in st if "sleep" in s.get("run", "")]
    assert wait["if"] == retry["if"]
    assert st.index(first) < st.index(wait) < st.index(retry)


def test_sarif_is_fetched_outside_the_checkout_and_uploaded_from_there():
    st = steps("zizmor-upload")
    (first,) = [s for s in st if s.get("id") == "fetch"]
    (upload,) = [s for s in st if uses(s, "github/codeql-action/upload-sarif")]
    assert first["with"]["path"].startswith("${{ runner.temp }}/")
    assert upload["with"]["sarif_file"].startswith(first["with"]["path"] + "/")
    assert upload["with"]["category"] == "zizmor"


def test_only_fork_pull_requests_may_fail_the_upload_quietly():
    (upload,) = [s for s in steps("zizmor-upload") if uses(s, "github/codeql-action/upload-sarif")]
    cond = upload["continue-on-error"]
    assert "github.event_name == 'pull_request'" in cond
    assert "head.repo.full_name != github.repository" in cond


def test_the_online_audit_never_runs_on_pull_requests_and_uploads_nothing():
    job = JOBS["zizmor-online"]
    assert job["if"] == "github.event_name != 'pull_request'"
    assert set(job["permissions"]) == {"contents"}
    assert not any(uses(s, "actions/upload-artifact") or uses(s, "github/codeql-action")
                   for s in job["steps"])
    assert "--min-severity medium --format github" in run_lines("zizmor-online")


def test_every_zizmor_run_audits_everything_strictly():
    runs = [line for job in ("zizmor", "zizmor-online") for line in run_lines(job).splitlines()
            if re.match(r"\s*zizmor\s", line)]
    assert len(runs) == 3
    for line in runs:
        assert "--collect=all" in line and "--strict-collection" in line


def test_each_job_installs_only_its_scanner_from_the_pinned_file():
    pins = (ROOT / ".github" / "scanners" / "requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^zizmor==\d", pins, re.M) and re.search(r"^pip-audit==\d", pins, re.M)
    constraint = "-c .github/scanners/requirements.txt"
    assert f"{constraint} zizmor" in run_lines("zizmor")
    assert f"{constraint} zizmor" in run_lines("zizmor-online")
    audit = run_lines("pip-audit")
    assert f"{constraint} pip-audit" in audit and "zizmor" not in audit


def test_checkouts_never_persist_credentials():
    for name in JOBS:
        for s in steps(name):
            if uses(s, "actions/checkout"):
                assert s["with"]["persist-credentials"] is False, name
