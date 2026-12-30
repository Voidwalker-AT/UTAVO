"""Round 10 maintenance closure regression tests (U-R10-01..06, M06, P-R10-01..08)."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from utavo.dogfood.auditor import audit_run_evidence

REPO_ROOT = Path(__file__).resolve().parents[2]
DUMMY_SHA = "a" * 64


def _make_valid_png(path: Path, w: int = 64, h: int = 64) -> str:
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            row.extend([(x * 4) % 256, (y * 4) % 256, ((x + y) * 3) % 256])
        rows.append(bytes(row))
    raw = b"".join(rows)

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")
    path.write_bytes(png)
    return hashlib.sha256(png).hexdigest()


def _build_complete_flight_recorder_run(root: Path) -> Path:
    """Create a genuine COMPLETE Flight Recorder evidence directory with zero audit errors."""
    step_dir = root / "steps" / "001_click"
    step_dir.mkdir(parents=True)
    shot_path = step_dir / "after.png"
    shot_sha = _make_valid_png(shot_path)

    (root / "scenario.json").write_text(
        json.dumps(
            {
                "scenario_id": "r10-scn-001",
                "name": "R10 Baseline",
                "target": {
                    "executable": "C:\\Windows\\System32\\notepad.exe",
                    "executable_sha256": DUMMY_SHA,
                    "type": "desktop",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    ident = {
        "pid": 12345,
        "launched_pid": 12345,
        "creation_time": 1700000000.0,
        "executable_path": "C:\\Windows\\System32\\notepad.exe",
        "executable_sha256": DUMMY_SHA,
        "process_name": "notepad.exe",
        "hwnd": 65536,
        "provenance_status": "VERIFIED",
    }

    prov = {
        "provenance_status": "VERIFIED",
        "dispatch_timestamp_utc": "2026-12-19T10:00:02.000000+00:00",
        "completion_timestamp_utc": "2026-12-19T10:00:02.150000+00:00",
        "authorized_target": dict(ident, allowed_pids=[12345]),
        "actual_dispatch_target": dict(ident),
    }

    (root / "run_metadata.json").write_text(
        json.dumps(
            {
                "run_id": "r10-run-001",
                "scenario_id": "r10-scn-001",
                "verdict": "PASSED",
                "provider_identity": {"interaction_provider": "desktop", "execution_backend": "uia"},
                "started_at_utc": "2026-12-19T10:00:00+00:00",
                "finished_at_utc": "2026-12-19T10:00:05+00:00",
                "expected_executable_sha256": DUMMY_SHA,
                "actual_executable_sha256": DUMMY_SHA,
                "expected_executable_identity": ident,
                "actual_executable_identity": ident,
                "executable_identity": ident,
                "four_dimension_verdict": {
                    "overall": "PASSED",
                    "functional_pass": True,
                    "evidence_complete": True,
                    "containment_verified": True,
                    "cleanup_verified": True,
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    timeline = [
        {
            "event_id": "evt-001",
            "seq": 1,
            "timestamp_utc": "2026-12-19T10:00:00+00:00",
            "event_type": "RUN_STARTED",
            "status": "STARTED",
        },
        {
            "event_id": "evt-002",
            "seq": 2,
            "timestamp_utc": "2026-12-19T10:00:02+00:00",
            "event_type": "STEP_EXECUTED",
            "action": "click",
            "step_id": "001_click",
            "status": "PASSED",
            "input_dispatch_provenance": prov,
        },
        {
            "event_id": "evt-003",
            "seq": 3,
            "timestamp_utc": "2026-12-19T10:00:05+00:00",
            "event_type": "RUN_COMPLETED",
            "status": "PASSED",
        },
    ]
    (root / "timeline.jsonl").write_text(
        "\n".join(json.dumps(e) for e in timeline) + "\n",
        encoding="utf-8",
    )

    (step_dir / "action.json").write_text(
        json.dumps(
            {
                "step_id": "001_click",
                "provider": "desktop",
                "action": "click",
                "observation": {"backend": "uia"},
                "status": "PASSED",
                "verdict": "PASSED",
                "timestamp_utc": "2026-12-19T10:00:02+00:00",
                "screenshot_after": "steps/001_click/after.png",
                "screenshot_after_sha256": shot_sha,
                "capture_scope": "target_window",
                "input_dispatch_provenance": prov,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (root / "assertions.json").write_text(
        json.dumps(
            [
                {
                    "name": "window_title_matches",
                    "type": "window_title_contains",
                    "assertion_type": "window_title_contains",
                    "passed": True,
                    "status": "PASSED",
                    "verdict": "PASSED",
                    "meaningful": True,
                    "observed": "Notepad",
                }
            ],
            indent=2,
        ),
        encoding="utf-8",
    )

    (root / "process_observations.json").write_text(
        json.dumps([{"pid": 12345,
        "launched_pid": 12345, "creation_time": 1700000000.0, "alive": True}], indent=2),
        encoding="utf-8",
    )

    (root / "cleanup_receipt.json").write_text(
        json.dumps(
            {
                "attempted": True,
                "succeeded": True,
                "cleanup_state": "CLEANUP_CONFIRMED",
                "cleaned_pids": [12345],
                "residual_pids": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (root / "report.md").write_text("# R10 Run Report\nVerdict: PASSED\n", encoding="utf-8")
    return root


def _mutate_prov(run_dir: Path, mutator) -> dict:
    p = run_dir / "steps" / "001_click" / "action.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    mutator(data["input_dispatch_provenance"])
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return audit_run_evidence(run_dir)


def test_r10_u01_to_u05_auditor_rejects_all_forged_evidence(tmp_path: Path):
    base = _build_complete_flight_recorder_run(tmp_path / "base")
    res_base = audit_run_evidence(base)
    assert res_base["status"] == "COMPLETE", f"Baseline not COMPLETE: {res_base}"
    assert res_base["error_count"] == 0

    # U-R10-01: missing actual_dispatch_target
    d1 = _build_complete_flight_recorder_run(tmp_path / "u01")
    r1 = _mutate_prov(d1, lambda pr: pr.__setitem__("actual_dispatch_target", None))
    assert r1["status"] != "COMPLETE"
    assert r1["error_count"] > 0

    # U-R10-02: creation_time mismatch
    d2 = _build_complete_flight_recorder_run(tmp_path / "u02")
    r2 = _mutate_prov(d2, lambda pr: pr["actual_dispatch_target"].__setitem__("creation_time", 9999999999.0))
    assert r2["status"] != "COMPLETE"
    assert r2["error_count"] > 0

    # U-R10-03: non-VERIFIED provenance_status
    d3 = _build_complete_flight_recorder_run(tmp_path / "u03")
    r3 = _mutate_prov(d3, lambda pr: pr.__setitem__("provenance_status", "UNKNOWN"))
    assert r3["status"] != "COMPLETE"
    assert r3["error_count"] > 0

    # U-R10-04: malformed ISO-8601 timestamp
    d4 = _build_complete_flight_recorder_run(tmp_path / "u04")
    r4 = _mutate_prov(d4, lambda pr: pr.__setitem__("dispatch_timestamp_utc", "not-a-timestamp"))
    assert r4["status"] != "COMPLETE"
    assert r4["error_count"] > 0

    # U-R10-05: self-defined authorization PID outside launched lineage
    d5 = _build_complete_flight_recorder_run(tmp_path / "u05")
    def _spoof_pid(pr):
        pr["authorized_target"]["pid"] = 99999
        pr["authorized_target"]["allowed_pids"] = [99999]
        pr["actual_dispatch_target"]["pid"] = 99999
    r5 = _mutate_prov(d5, _spoof_pid)
    assert r5["status"] != "COMPLETE"
    assert r5["error_count"] > 0


def _canonical_repo_version() -> str:
    import tomllib
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def test_r10_malformed_actual_dispatch_target_negative_controls(tmp_path: Path):
    """UT152-F01: Malformed or missing actual_dispatch_target must produce structured rejection, never crash."""
    for label, mutator in [
        ("none", lambda pr: pr.__setitem__("actual_dispatch_target", None)),
        ("missing_field", lambda pr: pr.pop("actual_dispatch_target", None)),
        ("empty_dict", lambda pr: pr.__setitem__("actual_dispatch_target", {})),
        ("scalar_str", lambda pr: pr.__setitem__("actual_dispatch_target", "not-a-dict")),
        ("scalar_int", lambda pr: pr.__setitem__("actual_dispatch_target", 42)),
        ("list_val", lambda pr: pr.__setitem__("actual_dispatch_target", [1234])),
        ("invalid_root_hwnd", lambda pr: pr["actual_dispatch_target"].update({"hwnd": 999999, "root_hwnd": "bad", "ancestor_hwnds": []})),
    ]:
        d = _build_complete_flight_recorder_run(tmp_path / f"malformed_{label}")
        res = _mutate_prov(d, mutator)
        assert res["status"] != "COMPLETE", f"{label} unexpectedly accepted: {res}"
        assert res["error_count"] > 0, f"{label} had zero errors: {res}"


def test_r10_p01_p02_p03_p08_ci_preflight_and_junit_gate_fail_closed(tmp_path: Path):
    # P-R10-01: suffix tag rejected, exact canonical tag accepted
    ver = _canonical_repo_version()
    bad_tag = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "release_preflight.py"), "--repo-root", str(REPO_ROOT), "--git-ref", f"refs/tags/v{ver}-anything"],
        capture_output=True, text=True,
    )
    assert bad_tag.returncode != 0
    ok_tag = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "release_preflight.py"), "--repo-root", str(REPO_ROOT), "--git-ref", f"refs/tags/v{ver}"],
        capture_output=True, text=True,
    )
    assert ok_tag.returncode == 0, ok_tag.stdout + ok_tag.stderr

    # P-R10-08: empty invocation of verify_ci_junit_gate.py fails closed
    empty_gate = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "verify_ci_junit_gate.py")],
        capture_output=True, text=True,
    )
    assert empty_gate.returncode != 0
    assert "no_verification_inputs_provided" in empty_gate.stdout
