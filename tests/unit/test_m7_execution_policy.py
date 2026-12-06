"""Milestone 7 tests for execution policies, bounded streaming output, scope enforcement, and process-tree cleanup."""

import os
import sys
import time
from pathlib import Path

import pytest

from utavo.execution.process_control import run_bounded_command, validate_execution_scope
from utavo.execution.ulvo_systems_utility_adapter import _is_pid_alive
from utavo.models.policy import ExecutionPolicy


def test_invalid_execution_scope_is_rejected(tmp_path: Path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    with pytest.raises(ValueError, match="escapes allowed_working_dir"):
        validate_execution_scope(outside, str(allowed))

    pol = ExecutionPolicy(timeout_seconds=5.0, allowed_working_dir=str(allowed))
    with pytest.raises(ValueError, match="escapes allowed_working_dir"):
        run_bounded_command([sys.executable, "-c", "print(1)"], cwd=outside, policy=pol)


def test_excessive_output_is_bounded_with_explicit_truncation(tmp_path: Path):
    pol = ExecutionPolicy(timeout_seconds=10.0, max_stdout_bytes=1024, max_stderr_bytes=512)
    res = run_bounded_command(
        [sys.executable, "-c", "import sys; sys.stdout.write('A'*50000); sys.stderr.write('E'*10000)"],
        cwd=tmp_path,
        policy=pol,
    )
    assert res.timed_out is False
    assert res.exit_code == 0
    assert res.stdout_truncated is True
    assert res.stderr_truncated is True
    assert res.stdout_bytes_captured == 1024
    assert res.stderr_bytes_captured == 512


def test_hanging_process_and_owned_child_tree_are_terminated_cleanly(tmp_path: Path):
    pid_file = tmp_path / "grandchild.pid"
    script = tmp_path / "spawn_and_hang.py"
    script.write_text(
        "import subprocess, sys, time, pathlib\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path(r'{pid_file}').write_text(str(p.pid), encoding='utf-8')\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    pol = ExecutionPolicy(timeout_seconds=1.5, enforce_process_tree_cleanup=True)
    res = run_bounded_command([sys.executable, str(script)], cwd=tmp_path, policy=pol)

    assert res.timed_out is True
    assert res.process_tree_terminated is True
    if os.name == "nt":
        assert res.process_tree_cleanup_mechanism == "windows_job_object"

    # Give OS a tiny moment to reap handle state, then verify grandchild PID is dead
    time.sleep(0.25)
    assert pid_file.is_file()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert _is_pid_alive(grandchild_pid) is False
