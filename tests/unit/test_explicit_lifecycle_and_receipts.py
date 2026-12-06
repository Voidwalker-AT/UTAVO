"""Tests for explicit UlvoLifecycleMode contract and versioned ULVO execution receipts."""

import json
import tempfile
from pathlib import Path

from utavo.execution.ulvo_runner import (
    EXECUTION_RECEIPT_SCHEMA_VERSION,
    LIFECYCLE_MARKER_FILENAME,
    UlvoLifecycleMode,
    build_versioned_execution_receipt,
    resolve_ulvo_lifecycle,
    ulvo_keep_env_flags,
)


def test_explicit_lifecycle_policy_precedence_over_path_heuristics(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("UTAVO_ULVO_LIFECYCLE", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_KEEP_ENV", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_EPHEMERAL", raising=False)

    # 1. Permanent project under TEMP explicitly declaring persistent via .utavo_lifecycle.json
    perm_in_temp = tmp_path / "important_temp_worktree"
    perm_in_temp.mkdir()
    (perm_in_temp / LIFECYCLE_MARKER_FILENAME).write_text(
        json.dumps({"lifecycle_mode": "persistent"}), encoding="utf-8"
    )
    mode, src = resolve_ulvo_lifecycle(perm_in_temp)
    assert mode == UlvoLifecycleMode.PERSISTENT
    assert src == "project_marker"
    assert ulvo_keep_env_flags(perm_in_temp) == ["--keep-env"]

    # 2. Disposable fixture inside permanent repository (real in-repo fixture!)
    repo_fixture = Path(__file__).resolve().parents[1] / "fixtures" / "ulvo_pytest_fixture"
    mode_fx, src_fx = resolve_ulvo_lifecycle(repo_fixture)
    assert mode_fx == UlvoLifecycleMode.DISPOSABLE
    assert src_fx == "project_marker"
    assert ulvo_keep_env_flags(repo_fixture) == []

    # 3. Explicit argument overrides project marker and env var
    monkeypatch.setenv("UTAVO_ULVO_LIFECYCLE", "disposable")
    mode_arg, src_arg = resolve_ulvo_lifecycle(perm_in_temp, explicit_mode=UlvoLifecycleMode.REUSABLE)
    assert mode_arg == UlvoLifecycleMode.REUSABLE
    assert src_arg == "explicit_argument"
    assert ulvo_keep_env_flags(perm_in_temp, explicit_mode=UlvoLifecycleMode.REUSABLE) == ["--keep-env"]

    # 4. Env var cleanly overrides project marker (so benchmarks and operators control effective lifecycle)
    monkeypatch.setenv("UTAVO_ULVO_LIFECYCLE", "persistent")
    mode_ov, src_ov = resolve_ulvo_lifecycle(repo_fixture)
    assert mode_ov == UlvoLifecycleMode.PERSISTENT
    assert src_ov == "env_override"

    # 5. Undeclared project under TEMP defaults conservatively to PERSISTENT (zero path heuristics!)
    monkeypatch.delenv("UTAVO_ULVO_LIFECYCLE", raising=False)
    plain_tmp = Path(tempfile.gettempdir()) / "utavo_plain_temp_dir_test"
    mode_def, src_def = resolve_ulvo_lifecycle(plain_tmp)
    assert mode_def == UlvoLifecycleMode.PERSISTENT
    assert src_def == "default_persistent"

    # 6. Malformed .utavo_lifecycle.json (arrays, strings, numbers, null, invalid JSON, unknown mode) fail safe to PERSISTENT
    for idx, bad_payload in enumerate(["[]", '"disposable"', "123", "null", '{"lifecycle_mode": "turbo"}', "{bad json"]):
        bad_dir = tmp_path / f"bad_marker_{idx}"
        bad_dir.mkdir()
        (bad_dir / LIFECYCLE_MARKER_FILENAME).write_text(bad_payload, encoding="utf-8")
        bm, bs = resolve_ulvo_lifecycle(bad_dir)
        assert bm == UlvoLifecycleMode.PERSISTENT
        assert bs == "malformed_marker_safe_default"


def test_versioned_execution_receipt_rejects_spoofed_envelope_and_separates_fields():
    # Spoofed envelope claims exit_code=0 while authoritative OS exit code is 7
    receipt = build_versioned_execution_receipt(
        command_argv=["ulvo.exe", "run", "--json", "C:/proj", "python", "bad.py"],
        lifecycle_mode=UlvoLifecycleMode.DISPOSABLE,
        lifecycle_source="project_marker",
        os_exit_code=7,
        envelope_exit_code=0,
        effective_exit_code=7,
        ulvo_envelope={"exit_code": 0, "environment_id": "env_spoof_123"},
        timed_out=False,
        launch_error=None,
        cleanup_result=None,
        duration_ms=42.5,
        stdout_path="ev/out.log",
        stderr_path="ev/err.log",
    )
    assert receipt["receipt_schema_version"] == EXECUTION_RECEIPT_SCHEMA_VERSION
    assert receipt["lifecycle_mode"] == "disposable"
    assert receipt["os_exit_code"] == 7
    assert receipt["effective_exit_code"] == 7
    assert receipt["ulvo_status"] == "target_failed"
    assert receipt["envelope_trust_warning"] is not None
    assert "spoofed_or_conflicting_envelope" in receipt["envelope_trust_warning"]

    # Timeout receipt
    t_receipt = build_versioned_execution_receipt(
        command_argv=["ulvo.exe", "run", "--json", "C:/proj", "python", "hang.py"],
        lifecycle_mode=UlvoLifecycleMode.REUSABLE,
        lifecycle_source="explicit_argument",
        os_exit_code=None,
        envelope_exit_code=None,
        effective_exit_code=None,
        ulvo_envelope=None,
        timed_out=True,
        launch_error="Timed out",
        cleanup_result={"method": "taskkill", "terminated": True},
        duration_ms=30001.0,
        stdout_path="ev/out.log",
        stderr_path="ev/err.log",
    )
    assert t_receipt["ulvo_status"] == "launch_error"
    assert t_receipt["timed_out"] is True
    assert t_receipt["cleanup_result"]["terminated"] is True
