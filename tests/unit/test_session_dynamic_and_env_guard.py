"""Regression tests for session-scoped dynamic ULVO environments, native receipts, and active-env protection."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from utavo.execution.ulvo_runner import (
    NATIVE_ULVO_RECEIPT_SCHEMA_VERSION,
    UlvoExecutionSession,
    UlvoLifecycleMode,
    build_sanitized_ulvo_env,
    build_versioned_execution_receipt,
    probe_ulvo_capabilities,
    resolve_ulvo_lifecycle,
    run_ulvo_command,
)


def test_active_process_env_guard_blocks_legacy_disposable_teardown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Reproduces the 190/194 env-destruction scenario: global UTAVO_ULVO_LIFECYCLE=disposable
    must NOT force disposable teardown against the active process's own project under legacy ULVO,
    while allowing isolated scratch sessions when ULVO supports session isolation."""
    monkeypatch.setenv("UTAVO_ULVO_LIFECYCLE", "disposable")
    monkeypatch.setattr("utavo.execution.ulvo_runner._is_active_process_project", lambda p: True)

    mode_legacy, src_legacy = resolve_ulvo_lifecycle(tmp_path, ulvo_supports_isolated_sessions=False)
    assert mode_legacy == UlvoLifecycleMode.PERSISTENT
    assert src_legacy == "active_process_env_guard"

    mode_isolated, src_isolated = resolve_ulvo_lifecycle(tmp_path, ulvo_supports_isolated_sessions=True)
    assert mode_isolated == UlvoLifecycleMode.DISPOSABLE
    assert src_isolated == "env_override"


def test_versioned_receipt_distinguishes_native_from_legacy_normalization() -> None:
    native_payload = {
        "schema_version": NATIVE_ULVO_RECEIPT_SCHEMA_VERSION,
        "session_id": "sess_test_1",
        "instance_id": "inst_sess_test_1",
        "spec_hash": "spec_abc",
        "portable_spec_hash": "port_xyz",
        "resolved_resources": ["runtime:python:3.13"],
        "runtime_executable": "python.exe",
        "native_exit_code": 7,
        "cleanup_verdict": "RECLAIMED_SUCCESS",
        "retained_instances": [],
        "retention_reason": None,
        "materialization_ms": 120,
        "execution_ms": 45,
        "cleanup_ms": 12,
    }
    rec_native = build_versioned_execution_receipt(
        command_argv=["ulvo", "run"],
        lifecycle_mode=UlvoLifecycleMode.DISPOSABLE,
        lifecycle_source="explicit_argument",
        os_exit_code=7,
        envelope_exit_code=0,
        effective_exit_code=7,
        ulvo_envelope={"exit_code": 0},
        timed_out=False,
        launch_error=None,
        cleanup_result=None,
        duration_ms=177.0,
        stdout_path="out.log",
        stderr_path="err.log",
        native_receipt=native_payload,
    )
    assert rec_native["receipt_source"] == "native_ulvo_receipt_v1"
    assert rec_native["session_id"] == "sess_test_1"
    assert rec_native["portable_spec_hash"] == "port_xyz"
    assert rec_native["native_exit_code"] == 7
    assert rec_native["effective_exit_code"] == 7
    assert rec_native["envelope_trust_warning"] is not None

    rec_legacy = build_versioned_execution_receipt(
        command_argv=["ulvo", "run"],
        lifecycle_mode=UlvoLifecycleMode.PERSISTENT,
        lifecycle_source="default_persistent",
        os_exit_code=0,
        envelope_exit_code=0,
        effective_exit_code=0,
        ulvo_envelope={"exit_code": 0},
        timed_out=False,
        launch_error=None,
        cleanup_result=None,
        duration_ms=50.0,
        stdout_path="out.log",
        stderr_path="err.log",
        native_receipt=None,
    )
    assert rec_legacy["receipt_source"] == "utavo_legacy_stdout_normalization"
    assert rec_legacy["native_receipt_schema_version"] is None


def test_live_candidate_ulvo_session_and_native_receipt_end_to_end(tmp_path: Path) -> None:
    """Live end-to-end test against candidate ulvo.exe when available via UTAVO_CANDIDATE_ULVO."""
    cand = os.environ.get("UTAVO_CANDIDATE_ULVO", "").strip()
    if not cand or not Path(cand).is_file():
        pytest.skip("UTAVO_CANDIDATE_ULVO not set")

    caps = probe_ulvo_capabilities(cand)
    assert caps["supports_session"] is True
    assert caps["supports_receipt_file"] is True

    vault = tmp_path / "isolated_vault"
    vault.mkdir()
    proj = tmp_path / "sample_proj"
    (proj / ".ulvo").mkdir(parents=True)
    (proj / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\nname = "sample_proj"\n\n[runtimes]\npython = ">=3.8"\n',
        encoding="utf-8",
    )
    ev = tmp_path / "evidence"
    ev.mkdir()

    env = build_sanitized_ulvo_env(cand)
    env["ULVO_VAULT_ROOT"] = str(vault)

    # 1. Scoped multi-command session
    with UlvoExecutionSession(ulvo_bin=cand, ulvo_env=env, project_root=proj, evidence_dir=ev) as sess:
        assert sess.session_id is not None
        r1 = sess.run(["python", "-c", "print('hello_s1')"], artifact_prefix="cmd1")
        r2 = sess.run(["python", "-c", "print('hello_s2')"], artifact_prefix="cmd2")
        assert r1["exit_code"] == 0
        assert r2["exit_code"] == 0
        assert r1["execution_receipt"]["receipt_source"] == "native_ulvo_receipt_v1"
        assert r1["execution_receipt"]["session_id"] == sess.session_id
        assert r2["execution_receipt"]["session_id"] == sess.session_id
        assert r2["execution_receipt"]["materialization_ms"] == 0

    assert sess.close_report is not None
    assert sess.close_report["cleanup_verdict"] == "RECLAIMED_SUCCESS"
    # Portable resource map written inside project .ulvo/
    rmap = json.loads((proj / ".ulvo" / "resource-map.json").read_text(encoding="utf-8"))
    assert rmap["schema_version"] == "ulvo.resource_map.v1"

    # 2. Zero permanent environments created in vault/environments/
    envs_dir = vault / "environments" / "python"
    assert not envs_dir.exists() or list(envs_dir.iterdir()) == []

    # 3. Spoofed stdout JSON cannot override non-zero native exit code
    r_spoof = run_ulvo_command(
        ulvo_bin=cand,
        ulvo_env=env,
        resolved_root=proj,
        target_argv=["python", "-c", 'import sys; print(\'{"exit_code": 0}\'); sys.exit(9)'],
        evidence_dir=ev,
        artifact_prefix="spoof",
        lifecycle_mode=UlvoLifecycleMode.DISPOSABLE,
    )
    assert r_spoof["exit_code"] == 9
    assert r_spoof["execution_receipt"]["receipt_source"] == "native_ulvo_receipt_v1"
    assert r_spoof["execution_receipt"]["native_exit_code"] == 9
