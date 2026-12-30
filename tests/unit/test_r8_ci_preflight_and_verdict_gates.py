"""Round 8 CI01-CI15 negative-control & fail-closed preflight/verdict gate tests."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_script(name: str):
    path = REPO_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_ci01_live_repo_preflight_passes():
    import tomllib
    ver = str(tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])
    preflight = _load_script("release_preflight")
    v_ok, v_rep = preflight.check_version_alignment(REPO_ROOT, git_ref=f"refs/tags/v{ver}")
    w_ok, w_rep = preflight.check_workflow_integrity(REPO_ROOT / ".github/workflows/release.yml")
    assert v_ok, v_rep
    assert w_ok, w_rep
    assert v_rep["canonical_version"] == ver


def test_ci02_version_mismatch_fails_closed(tmp_path: pathlib.Path):
    preflight = _load_script("release_preflight")
    (tmp_path / "pyproject.toml").write_text('version = "1.5.0"\n', encoding="utf-8")
    (tmp_path / "apps/utavo-desktop/src-tauri").mkdir(parents=True)
    (tmp_path / "installer").mkdir(parents=True)
    (tmp_path / "apps/utavo-desktop/package.json").write_text('{"version": "1.4.1"}\n', encoding="utf-8")
    (tmp_path / "apps/utavo-desktop/src-tauri/Cargo.toml").write_text('version = "1.5.0"\n', encoding="utf-8")
    (tmp_path / "apps/utavo-desktop/src-tauri/tauri.conf.json").write_text('{"version": "1.5.0"}\n', encoding="utf-8")
    (tmp_path / "installer/utavo_installer.iss").write_text('#define AppVersion "1.5.0"\n', encoding="utf-8")
    ok, rep = preflight.check_version_alignment(tmp_path)
    assert not ok
    assert any("version_mismatch" in r for r in rep["reasons"])


def test_ci03_tag_version_mismatch_fails_closed(tmp_path: pathlib.Path):
    preflight = _load_script("release_preflight")
    ok, rep = preflight.check_version_alignment(REPO_ROOT, git_ref="refs/tags/v1.4.1")
    assert not ok
    assert any("tag_version_mismatch" in r for r in rep["reasons"])


def test_ci04_workflow_missing_tag_gate_fails_closed(tmp_path: pathlib.Path):
    preflight = _load_script("release_preflight")
    wf = tmp_path / "release.yml"
    wf.write_text(
        "jobs:\n  publish-github-release:\n    needs: [build-artifacts, standalone-verify, ulvo-verify, linux-native-cli-verify]\n    steps:\n      - run: echo SHA256SUMS.txt verify_ci_junit_gate.py\n",
        encoding="utf-8",
    )
    ok, rep = preflight.check_workflow_integrity(wf)
    assert not ok
    assert "publish_job_not_tag_gated" in rep["reasons"]


def test_ci05_workflow_continue_on_error_fails_closed(tmp_path: pathlib.Path):
    preflight = _load_script("release_preflight")
    wf = tmp_path / "release.yml"
    wf.write_text(
        "jobs:\n  build:\n    continue-on-error: true\n  publish-github-release:\n    if: startsWith(github.ref, 'refs/tags/v')\n    needs: [build-artifacts, standalone-verify, ulvo-verify, linux-native-cli-verify]\n    steps:\n      - run: echo SHA256SUMS.txt verify_ci_junit_gate.py\n",
        encoding="utf-8",
    )
    ok, rep = preflight.check_workflow_integrity(wf)
    assert not ok
    assert "forbidden_continue_on_error_in_mandatory_workflow" in rep["reasons"]


def test_ci06_workflow_junit_warn_fails_closed(tmp_path: pathlib.Path):
    preflight = _load_script("release_preflight")
    wf = tmp_path / "release.yml"
    wf.write_text(
        "jobs:\n  build:\n    steps:\n      - with:\n          if-no-files-found: warn\n  publish-github-release:\n    if: startsWith(github.ref, 'refs/tags/v')\n    needs: [build-artifacts, standalone-verify, ulvo-verify, linux-native-cli-verify]\n    steps:\n      - run: echo SHA256SUMS.txt verify_ci_junit_gate.py\n",
        encoding="utf-8",
    )
    ok, rep = preflight.check_workflow_integrity(wf)
    assert not ok
    assert "non_blocking_junit_upload_warn" in rep["reasons"]


def test_ci07_junit_nonzero_exit_code_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "j.xml"
    junit.write_text('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="a" name="t1"/></testsuite>', encoding="utf-8")
    ok, rep = gate.validate_junit(junit, pytest_exit_code=1, min_tests=1, min_passed=1)
    assert not ok
    assert "pytest_exit_code_nonzero:1" in rep["reasons"]


def test_ci08_junit_missing_or_malformed_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    ok1, _ = gate.validate_junit(tmp_path / "missing.xml", pytest_exit_code=0)
    assert not ok1
    bad = tmp_path / "bad.xml"
    bad.write_text("<testsuite><broken", encoding="utf-8")
    ok2, _ = gate.validate_junit(bad, pytest_exit_code=0)
    assert not ok2


def test_ci09_junit_zero_tests_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "empty.xml"
    junit.write_text('<testsuite tests="0" failures="0" errors="0" skipped="0"></testsuite>', encoding="utf-8")
    ok, rep = gate.validate_junit(junit, pytest_exit_code=0, min_tests=1, min_passed=1)
    assert not ok
    assert "zero_tests_executed" in rep["reasons"]


def test_ci10_junit_all_skipped_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "skip.xml"
    junit.write_text('<testsuite tests="1" failures="0" errors="0" skipped="1"><testcase classname="a" name="t1"><skipped/></testcase></testsuite>', encoding="utf-8")
    ok, rep = gate.validate_junit(junit, pytest_exit_code=0, min_tests=1, min_passed=1)
    assert not ok
    assert "all_tests_skipped_or_nonpassing" in rep["reasons"]


def test_ci11_junit_forged_suite_totals_fail_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "forged.xml"
    junit.write_text('<testsuite tests="10" failures="0" errors="0" skipped="0"><testcase classname="a" name="t1"/></testsuite>', encoding="utf-8")
    ok, rep = gate.validate_junit(junit, pytest_exit_code=0, min_tests=1, min_passed=1)
    assert not ok
    assert any("suite_total_mismatch" in r for r in rep["reasons"])


def test_ci12_junit_unpermitted_skip_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "unperm.xml"
    junit.write_text(
        '<testsuite tests="2" failures="0" errors="0" skipped="1">'
        '<testcase classname="a" name="t1"/>'
        '<testcase classname="a" name="t2"><skipped/></testcase>'
        '</testsuite>',
        encoding="utf-8",
    )
    ok, rep = gate.validate_junit(junit, pytest_exit_code=0, min_tests=2, min_passed=1, allowed_skip_tests=[])
    assert not ok
    assert any("unpermitted_skip:a::t2" in r for r in rep["reasons"])


def test_ci13_junit_missing_required_suite_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    junit = tmp_path / "suite.xml"
    junit.write_text('<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="other" name="t1"/></testsuite>', encoding="utf-8")
    ok, rep = gate.validate_junit(junit, pytest_exit_code=0, min_tests=1, min_passed=1, require_suites=["tests.unit.test_r8"])
    assert not ok
    assert any("missing_or_nonpassing_required_suite" in r for r in rep["reasons"])


def test_ci14_mandatory_job_failure_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    jobs = tmp_path / "jobs.json"
    jobs.write_text(json.dumps({"build-artifacts": "success", "standalone-verify": "failure"}), encoding="utf-8")
    ok, rep = gate.validate_jobs(jobs, ["build-artifacts", "standalone-verify"])
    assert not ok
    assert "mandatory_job_not_success:standalone-verify=failure" in rep["reasons"]


def test_ci15_sha256_manifest_tamper_fails_closed(tmp_path: pathlib.Path):
    gate = _load_script("verify_ci_junit_gate")
    art = tmp_path / "utavo-1.5.0-py3-none-any.whl"
    art.write_bytes(b"original-wheel-bytes")
    bad_sha = hashlib.sha256(b"different-bytes").hexdigest()
    manifest = tmp_path / "SHA256SUMS.txt"
    manifest.write_text(f"{bad_sha}  {art.name}\n", encoding="utf-8")
    ok, rep = gate.validate_sha256sums(manifest)
    assert not ok
    assert f"sha256_mismatch:{art.name}" in rep["reasons"]
