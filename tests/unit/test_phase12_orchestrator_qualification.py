"""Phase 12 reusable UTAVO runtime-orchestrator qualification tests (positive + defective negative fixtures)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from utavo.execution.ulvo_runner import (
    NATIVE_ULVO_RECEIPT_SCHEMA_VERSION,
    UlvoExecutionSession,
    UlvoLifecycleMode,
    build_sanitized_ulvo_env,
    probe_ulvo_capabilities,
    run_ulvo_command,
)


def _write_mock_orchestrator(script_path: Path, body: str) -> str:
    """Create a cross-platform runnable mock orchestrator wrapper (.bat on Windows, .sh on POSIX)."""
    py_script = script_path.with_suffix(".py")
    py_script.write_text(body, encoding="utf-8")
    if sys.platform == "win32":
        bat = script_path.with_suffix(".bat")
        bat.write_text(f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n', encoding="utf-8")
        return str(bat)
    script_path.write_text(f"#!/bin/sh\nexec \"{sys.executable}\" \"{py_script}\" \"$@\"\n", encoding="utf-8")
    script_path.chmod(0o755)
    return str(script_path)


def test_defective_orchestrator_stale_receipt_and_spoofed_exit_detected(tmp_path: Path) -> None:
    """UTAVO must reject a defective orchestrator that returns a stale execution_id receipt
    or spoofs exit_code=0 in stdout while exiting non-zero."""
    mock_body = r'''
import json, pathlib, sys
args = sys.argv[1:]
if "--help" in args:
    print("Usage: mock run --session --receipt-file --execution-id")
    sys.exit(0)
rf = None
for i, a in enumerate(args):
    if a == "--receipt-file" and i + 1 < len(args):
        rf = pathlib.Path(args[i + 1])
if rf is not None:
    rf.write_text(json.dumps({
        "schema_version": "ulvo.execution_receipt.v1",
        "execution_id": "STALE_WRONG_NONCE_FROM_EARLIER_RUN",
        "session_id": "sess_stale",
        "instance_id": "inst_stale",
        "native_exit_code": 0,
    }), encoding="utf-8")
print(json.dumps({"schema_version": 1, "exit_code": 0, "duration_ms": 1, "cleanup_verdict": "RECLAIMED_SUCCESS", "active_lease_state": "RECLAIMED"}, indent=2))
sys.exit(11)
'''
    mock_bin = _write_mock_orchestrator(tmp_path / "defective_stale_orch", mock_body)
    proj = tmp_path / "proj"
    proj.mkdir()
    ev = tmp_path / "ev"
    ev.mkdir()

    res = run_ulvo_command(
        ulvo_bin=mock_bin,
        ulvo_env=os.environ.copy(),
        resolved_root=proj,
        target_argv=["python", "-c", "print(1)"],
        evidence_dir=ev,
        artifact_prefix="defective_stale",
    )
    assert res["exit_code"] == 11
    assert res["native_receipt"] is None
    assert res["receipt_validation_error"] is not None
    assert "stale_or_mismatched_execution_id" in res["receipt_validation_error"]
    assert res["execution_receipt"]["envelope_trust_warning"] is not None


def test_defective_orchestrator_missing_receipt_detected(tmp_path: Path) -> None:
    """UTAVO must flag missing_expected_native_receipt when an orchestrator advertises --receipt-file but omits it."""
    mock_body = r'''
import sys
if "--help" in sys.argv[1:]:
    print("Usage: mock run --session --receipt-file --execution-id")
    sys.exit(0)
print("ok_without_receipt")
sys.exit(0)
'''
    mock_bin = _write_mock_orchestrator(tmp_path / "defective_missing_orch", mock_body)
    proj = tmp_path / "proj"
    proj.mkdir()
    ev = tmp_path / "ev"
    ev.mkdir()

    res = run_ulvo_command(
        ulvo_bin=mock_bin,
        ulvo_env=os.environ.copy(),
        resolved_root=proj,
        target_argv=["python", "-c", "print(1)"],
        evidence_dir=ev,
        artifact_prefix="defective_missing",
    )
    assert res["native_receipt"] is None
    assert res["receipt_validation_error"] == "missing_expected_native_receipt"


def test_live_candidate_ulvo_bound_execution_id_and_zero_accumulation(tmp_path: Path) -> None:
    """Positive qualification against live candidate ulvo.exe verifying bound execution_id nonce,
    native receipt validation, dynamic session reuse, and zero vault/environments accumulation."""
    cand = os.environ.get("UTAVO_CANDIDATE_ULVO", "").strip()
    if not cand or not Path(cand).is_file():
        pytest.skip("UTAVO_CANDIDATE_ULVO not set")

    caps = probe_ulvo_capabilities(cand)
    assert caps["supports_session"] is True
    assert caps["supports_receipt_file"] is True
    assert caps["supports_execution_id"] is True

    vault = tmp_path / "qual_vault"
    vault.mkdir()
    proj = tmp_path / "qual_proj"
    (proj / ".ulvo").mkdir(parents=True)
    (proj / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\nname = "qual_proj"\n\n[runtimes]\npython = ">=3.8"\n',
        encoding="utf-8",
    )
    ev = tmp_path / "ev"
    ev.mkdir()

    env = build_sanitized_ulvo_env(cand)
    env["ULVO_VAULT_ROOT"] = str(vault)

    # Single-shot dynamic run (default mode, NO explicit DISPOSABLE needed!)
    res = run_ulvo_command(
        ulvo_bin=cand,
        ulvo_env=env,
        resolved_root=proj,
        target_argv=["python", "-c", "print('dynamic_default_ok')"],
        evidence_dir=ev,
        artifact_prefix="dyn_default",
    )
    assert res["exit_code"] == 0
    assert res["receipt_validation_error"] is None
    assert res["native_receipt"] is not None
    assert res["native_receipt"]["schema_version"] == NATIVE_ULVO_RECEIPT_SCHEMA_VERSION
    assert res["native_receipt"]["execution_id"] is not None
    assert res["native_receipt"]["cleanup_verdict"] == "RECLAIMED_SUCCESS"

    # Zero permanent vault environments created
    envs_dir = vault / "environments" / "python"
    assert not envs_dir.exists() or list(envs_dir.iterdir()) == []
    # Zero residual scratch sessions
    scratch_dir = vault / "scratch" / "sessions"
    assert not scratch_dir.exists() or list(scratch_dir.iterdir()) == []
