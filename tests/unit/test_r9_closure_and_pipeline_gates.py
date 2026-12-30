"""Round 9 closure tests: U02 behavioral CLI, U04/U05 adversarial bundle mutations, and P01-P10 pipeline gates."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from utavo.cli import app
from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import (
    CleanupReceipt,
    DogfoodRun,
    DogfoodVerdict,
    ProviderIdentity,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PREFLIGHT = REPO_ROOT / "scripts" / "release_preflight.py"
JUNIT_GATE = REPO_ROOT / "scripts" / "verify_ci_junit_gate.py"


def _make_run(
    *,
    verdict: DogfoodVerdict,
    raw_behavioral_verdict: DogfoodVerdict,
    overall_4d: str,
    evidence_dir: Path,
) -> DogfoodRun:
    return DogfoodRun(
        run_id="dfrun-r9-cli-test",
        scenario_id="R9-CLI-01",
        scenario_name="R9 Behavioral CLI Test",
        scenario_hash="a" * 64,
        target_product="SynthApp",
        target_version="1.0.0",
        provider_identity=ProviderIdentity(
            interaction_provider="desktop",
            interaction_backend="uia",
            runtime_provider="native",
        ),
        approval_id="dfapr-r9-test",
        started_at="2026-12-19T17:00:00+00:00",
        finished_at="2026-12-19T17:00:05+00:00",
        duration_ms=5000.0,
        verdict=verdict,
        raw_behavioral_verdict=raw_behavioral_verdict,
        four_dimension_verdict={
            "behavioral_verdict": "VERIFIED_PASS",
            "evidence_integrity_verdict": overall_4d,
            "safety_containment_verdict": "VERIFIED_PASS",
            "cleanup_verdict": "VERIFIED_PASS",
            "overall_qualification_status": overall_4d,
        },
        cleanup_receipt=CleanupReceipt(attempted=True, succeeded=True),
        evidence_dir=str(evidence_dir),
    )


def test_u02_cli_dogfood_run_exits_nonzero_on_contradictory_or_downgraded_verdict(tmp_path: Path):
    """U02: Behavioral CLI execution via CliRunner (no source-text grep)."""
    runner = CliRunner()
    contradictory = _make_run(
        verdict=DogfoodVerdict.INCONCLUSIVE,
        raw_behavioral_verdict=DogfoodVerdict.PASSED,
        overall_4d="FAIL_EVIDENCE_INCOMPLETE",
        evidence_dir=tmp_path / "ev_bad",
    )
    with patch("utavo.cli.commands.dogfood.DogfoodService.run_scenario", return_value=contradictory):
        res = runner.invoke(
            app,
            ["--db-path", str(tmp_path / "u02.db"), "dogfood", "run", "R9-CLI-01", "--json"],
        )
    assert res.exit_code == 1, f"Expected exit code 1, got {res.exit_code}: {res.output}"
    payload = json.loads(res.output)
    assert payload["verdict"] == "INCONCLUSIVE"
    assert payload["raw_behavioral_verdict"] == "PASSED"
    assert payload["four_dimension_verdict"]["overall_qualification_status"] == "FAIL_EVIDENCE_INCOMPLETE"

    # Also test: raw verdict PASSED but 4D overall_qualification_status is FAIL_* -> MUST STILL EXIT 1!
    split_brain = _make_run(
        verdict=DogfoodVerdict.PASSED,
        raw_behavioral_verdict=DogfoodVerdict.PASSED,
        overall_4d="FAIL_SAFETY_VIOLATION",
        evidence_dir=tmp_path / "ev_split",
    )
    with patch("utavo.cli.commands.dogfood.DogfoodService.run_scenario", return_value=split_brain):
        res2 = runner.invoke(
            app,
            ["--db-path", str(tmp_path / "u02.db"), "dogfood", "run", "R9-CLI-01", "--json"],
        )
    assert res2.exit_code == 1

    # Positive control: PASSED + VERIFIED_PASS -> exit 0
    clean = _make_run(
        verdict=DogfoodVerdict.PASSED,
        raw_behavioral_verdict=DogfoodVerdict.PASSED,
        overall_4d="VERIFIED_PASS",
        evidence_dir=tmp_path / "ev_ok",
    )
    with patch("utavo.cli.commands.dogfood.DogfoodService.run_scenario", return_value=clean):
        res3 = runner.invoke(
            app,
            ["--db-path", str(tmp_path / "u02.db"), "dogfood", "run", "R9-CLI-01", "--json"],
        )
    assert res3.exit_code == 0


def _write_minimal_flight_recorder_bundle(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    step_dir = run_dir / "steps" / "001-click_canvas"
    step_dir.mkdir(parents=True, exist_ok=True)
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 128
    (step_dir / "after.png").write_bytes(png_bytes)
    png_sha = hashlib.sha256(png_bytes).hexdigest()

    action_obj = {
        "action_id": "dfrun-mut-act-001",
        "step_index": 1,
        "step_id": "click_canvas",
        "intended_action": "click",
        "verdict": "PASSED",
        "observed_response": {
            "ok": True,
            "method": "MouseClickCoords",
            "input_dispatch_provenance": {
                "requested_action": "click",
                "provenance_status": "VERIFIED",
                "authorized_target": {"pid": 1001, "hwnd": 5555, "allowed_pids": [1001]},
                "intended_dispatch_target": {"pid": 1001, "hwnd": 5555},
                "actual_dispatch_target": {"pid": 1001, "hwnd": 5555},
                "observable_outcome": "DISPATCHED_TO_AUTHORIZED_TARGET",
            },
        },
        "timestamp_utc": "2026-12-19T17:00:01+00:00",
    }
    (step_dir / "action.json").write_text(json.dumps(action_obj, indent=2), encoding="utf-8")
    (run_dir / "action_trace.json").write_text(json.dumps([action_obj], indent=2), encoding="utf-8")
    (run_dir / "scenario.json").write_text(
        json.dumps({"id": "MUT-01", "name": "Mutation Test", "target": {"kind": "desktop_application", "product": "SynthApp"}}),
        encoding="utf-8",
    )
    (run_dir / "run_metadata.json").write_text(
        json.dumps({
            "schema_version": 1,
            "run_id": "dfrun-mut-01",
            "scenario_id": "MUT-01",
            "verdict": "PASSED",
            "four_dimension_verdict": {
                "behavioral_verdict": "VERIFIED_PASS",
                "evidence_integrity_verdict": "VERIFIED_PASS",
                "safety_containment_verdict": "VERIFIED_PASS",
                "cleanup_verdict": "VERIFIED_PASS",
                "overall_qualification_status": "VERIFIED_PASS",
            },
        }),
        encoding="utf-8",
    )
    (run_dir / "run.json").write_text(
        json.dumps({
            "run_id": "dfrun-mut-01",
            "scenario_id": "MUT-01",
            "verdict": "PASSED",
            "four_dimension_verdict": {
                "behavioral_verdict": "VERIFIED_PASS",
                "evidence_integrity_verdict": "VERIFIED_PASS",
                "safety_containment_verdict": "VERIFIED_PASS",
                "cleanup_verdict": "VERIFIED_PASS",
                "overall_qualification_status": "VERIFIED_PASS",
            },
        }),
        encoding="utf-8",
    )
    (run_dir / "assertions.json").write_text(
        json.dumps([{"assertion_id": "a1", "verdict": "PASSED", "meaningful": True}]),
        encoding="utf-8",
    )
    (run_dir / "cleanup_receipt.json").write_text(
        json.dumps({"attempted": True, "succeeded": True, "residual_pids": [], "residual_paths": []}),
        encoding="utf-8",
    )
    (run_dir / "process_observations.json").write_text(json.dumps([]), encoding="utf-8")
    (run_dir / "screenshot_provenance.json").write_text(
        json.dumps([{"relative_path": "steps/001-click_canvas/after.png", "sha256": png_sha, "valid": True}]),
        encoding="utf-8",
    )
    (run_dir / "timeline.jsonl").write_text(
        json.dumps({"event_type": "step_completed", "step_id": "click_canvas"}) + "\n",
        encoding="utf-8",
    )
    (run_dir / "report.md").write_text("# Report\n", encoding="utf-8")


def test_u04_u05_auditor_catches_single_field_adversarial_mutations(tmp_path: Path):
    """U04/U05: Single-field adversarial mutations on Flight Recorder bundles must fail audit."""
    # Mutation 1: unauthorized_dispatch_target (U01 exact signature)
    b1 = tmp_path / "mut_dispatch"
    _write_minimal_flight_recorder_bundle(b1)
    act = json.loads((b1 / "action_trace.json").read_text(encoding="utf-8"))
    act[0]["observed_response"]["input_dispatch_provenance"]["actual_dispatch_target"]["pid"] = 99999
    (b1 / "action_trace.json").write_text(json.dumps(act), encoding="utf-8")
    r1 = audit_run_evidence(b1)
    assert not r1["complete"]
    assert any(i["code"] == "unauthorized_dispatch_target" for i in r1["issues"])

    # Mutation 2: contradictory overall_qualification_status=VERIFIED_PASS while a dimension failed
    b2 = tmp_path / "mut_4d"
    _write_minimal_flight_recorder_bundle(b2)
    run_data = json.loads((b2 / "run.json").read_text(encoding="utf-8"))
    run_data["four_dimension_verdict"]["cleanup_verdict"] = "FAIL_CLEANUP_RESIDUAL"
    (b2 / "run.json").write_text(json.dumps(run_data), encoding="utf-8")
    r2 = audit_run_evidence(b2)
    assert not r2["complete"]
    assert any("contradicts" in i["message"].lower() for i in r2["issues"])


def test_p07_to_p10_junit_and_sha256_gate_controls(tmp_path: Path):
    """P07-P10: JUnit skip cap, duplicate testcase IDs, complete artifact inventory, and path traversal."""
    # P08: duplicate testcase ID rejected
    dup_xml = tmp_path / "dup.xml"
    dup_xml.write_text(
        '<testsuite tests="2" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.unit.test_a" name="test_one"/>'
        '<testcase classname="tests.unit.test_a" name="test_one"/>'
        '</testsuite>',
        encoding="utf-8",
    )
    p8 = subprocess.run([sys.executable, str(JUNIT_GATE), '--junit', str(dup_xml)], capture_output=True, text=True)
    assert p8.returncode != 0 and "duplicate" in (p8.stdout + p8.stderr).lower()

    # P07: skip cap exceeded rejected
    skip_xml = tmp_path / "skip.xml"
    skip_xml.write_text(
        '<testsuite tests="2" failures="0" errors="0" skipped="1">'
        '<testcase classname="tests.unit.test_a" name="test_ok"/>'
        '<testcase classname="tests.unit.test_a" name="test_sk"><skipped message="env"/></testcase>'
        '</testsuite>',
        encoding="utf-8",
    )
    p7 = subprocess.run(
        [sys.executable, str(JUNIT_GATE), '--junit', str(skip_xml), "--max-skips", "0"],
        capture_output=True, text=True,
    )
    assert p7.returncode != 0 and "skip" in (p7.stdout + p7.stderr).lower()

    # P09 + P10: missing artifact pattern & path traversal rejected
    ok_xml = tmp_path / "ok.xml"
    ok_xml.write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.unit.test_a" name="test_ok"/>'
        '</testsuite>',
        encoding="utf-8",
    )
    dist = tmp_path / "dist"
    dist.mkdir()
    whl = dist / "utavo-1.5.0-py3-none-any.whl"
    whl.write_bytes(b"wheel-bytes")
    whl_sha = hashlib.sha256(b"wheel-bytes").hexdigest()
    sums = dist / "SHA256SUMS.txt"
    sums.write_text(f"{whl_sha}  utavo-1.5.0-py3-none-any.whl\n", encoding="utf-8")
    p9 = subprocess.run(
        [sys.executable, str(JUNIT_GATE), '--junit', str(ok_xml), "--sha256sums", str(sums), "--require-pattern", "*-setup.exe"],
        capture_output=True, text=True,
    )
    assert p9.returncode != 0

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"secret")
    out_sha = hashlib.sha256(b"secret").hexdigest()
    sums.write_text(f"{out_sha}  ../outside.bin\n", encoding="utf-8")
    p10 = subprocess.run(
        [sys.executable, str(JUNIT_GATE), '--junit', str(ok_xml), "--sha256sums", str(sums)],
        capture_output=True, text=True,
    )
    assert p10.returncode != 0


def test_p01_to_p06_live_release_preflight_passes():
    """Live UTAVO release_preflight.py passes strict YAML workflow & version checks."""
    import tomllib
    ver = str(tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])
    p = subprocess.run(
        [sys.executable, str(PREFLIGHT), "--repo-root", str(REPO_ROOT), "--git-ref", f"refs/tags/v{ver}"],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"Preflight failed:\n{p.stdout}\n{p.stderr}"
    # P01: spoofed tag suffix must be rejected
    p_spoof = subprocess.run(
        [sys.executable, str(PREFLIGHT), "--repo-root", str(REPO_ROOT), "--git-ref", f"refs/tags/v{ver}fake"],
        capture_output=True, text=True,
    )
    assert p_spoof.returncode != 0
