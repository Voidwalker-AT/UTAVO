"""Adversarial POSIX parent/child/grandchild cleanup regression tests (Phase 6 Cases A-G)."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from utavo.execution.process_control import ManagedProcessHandle, run_bounded_command
from utavo.models.policy import ExecutionPolicy

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX process-group cleanup tests")


def _pid_state(pid: int) -> str:
    """Return 'gone', 'zombie', or 'alive' using /proc/<pid>/stat when available."""
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            txt = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = txt.rfind(")")
            state = txt[rparen + 2 : rparen + 3] if rparen != -1 else "?"
            return "zombie" if state == "Z" else "alive"
        except OSError:
            return "gone"
    try:
        os.kill(pid, 0)
        return "alive"
    except ProcessLookupError:
        return "gone"
    except PermissionError:
        return "alive"


def _wait_gone(pids: list[int], timeout_s: float = 4.0) -> dict[int, str]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        states = {p: _pid_state(p) for p in pids}
        if all(s == "gone" for s in states.values()):
            return states
        time.sleep(0.05)
    return {p: _pid_state(p) for p in pids}


def _write_tree_script(root: Path) -> Path:
    script = root / "spawn_tree.py"
    script.write_text(
        """import json, os, signal, subprocess, sys, time
from pathlib import Path

mode = sys.argv[1]
out_dir = Path(sys.argv[2])
role = sys.argv[3]

def record(name):
    (out_dir / f"{name}.json").write_text(
        json.dumps({"pid": os.getpid(), "pgid": os.getpgrp(), "ppid": os.getppid()}),
        encoding="utf-8",
    )

if role == "grandchild":
    if mode == "ignore_sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    record("grandchild")
    if mode == "normal":
        time.sleep(0.1)
    else:
        time.sleep(60)
elif role == "child":
    if mode == "ignore_sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    gc = subprocess.Popen([sys.executable, __file__, mode, str(out_dir), "grandchild"])
    record("child")
    if mode == "normal":
        gc.wait()
    else:
        time.sleep(60)
elif role == "parent":
    ch = subprocess.Popen([sys.executable, __file__, mode, str(out_dir), "child"])
    record("parent")
    if mode == "normal":
        ch.wait()
    elif mode == "parent_exits_early":
        # Wait until both child & grandchild have published their PIDs, then parent exits!
        for _ in range(100):
            if (out_dir / "child.json").exists() and (out_dir / "grandchild.json").exists():
                break
            time.sleep(0.05)
        sys.exit(0)
    else:
        time.sleep(60)
""",
        encoding="utf-8",
    )
    return script


def _wait_pids_published(out_dir: Path, timeout_s: float = 5.0) -> dict[str, dict]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if all((out_dir / f"{k}.json").exists() for k in ("parent", "child", "grandchild")):
            return {k: json.loads((out_dir / f"{k}.json").read_text()) for k in ("parent", "child", "grandchild")}
        time.sleep(0.05)
    raise AssertionError("Timed out waiting for parent/child/grandchild PID files")


def test_case_a_normal_completion(tmp_path: Path) -> None:
    script = _write_tree_script(tmp_path)
    pid_dir = tmp_path / "case_a"
    pid_dir.mkdir()
    res = run_bounded_command(
        [sys.executable, str(script), "normal", str(pid_dir), "parent"],
        cwd=tmp_path,
        policy=ExecutionPolicy(timeout_seconds=10.0, allowed_working_dir=str(tmp_path)),
    )
    assert res.exit_code == 0 and not res.timed_out
    info = _wait_pids_published(pid_dir)
    states = _wait_gone([info["parent"]["pid"], info["child"]["pid"], info["grandchild"]["pid"]])
    assert all(s == "gone" for s in states.values()), states


def test_case_b_and_g_timeout_kills_descendants_preserves_sentinel(tmp_path: Path) -> None:
    script = _write_tree_script(tmp_path)
    pid_dir = tmp_path / "case_b"
    pid_dir.mkdir()
    # Case G: unrelated sentinel process in its own process group
    sentinel = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        res = run_bounded_command(
            [sys.executable, str(script), "hang", str(pid_dir), "parent"],
            cwd=tmp_path,
            policy=ExecutionPolicy(timeout_seconds=2.0, allowed_working_dir=str(tmp_path)),
        )
        assert res.timed_out is True
        assert res.process_tree_cleanup_mechanism == "posix_process_group"
        info = _wait_pids_published(pid_dir)
        assert info["parent"]["pgid"] == info["child"]["pgid"] == info["grandchild"]["pgid"]
        assert os.getpgid(sentinel.pid) != info["parent"]["pgid"]
        states = _wait_gone([info["parent"]["pid"], info["child"]["pid"], info["grandchild"]["pid"]])
        assert all(s == "gone" for s in states.values()), f"Surviving descendants: {states}"
        assert _pid_state(sentinel.pid) == "alive", "Unrelated sentinel was terminated!"
    finally:
        sentinel.kill()
        sentinel.wait(timeout=3)


def test_case_c_and_e_cancel_and_sigterm_ignoring_child(tmp_path: Path) -> None:
    script = _write_tree_script(tmp_path)
    for mode in ("hang", "ignore_sigterm"):
        pid_dir = tmp_path / f"case_{mode}"
        pid_dir.mkdir()
        handle = ManagedProcessHandle(
            [sys.executable, str(script), mode, str(pid_dir), "parent"],
            cwd=tmp_path,
            allowed_working_dir=str(tmp_path),
        )
        info = _wait_pids_published(pid_dir)
        assert all(_pid_state(info[k]["pid"]) == "alive" for k in ("parent", "child", "grandchild"))
        terminated, _ = handle.terminate(timeout_s=1.0)
        assert terminated is True
        states = _wait_gone([info["parent"]["pid"], info["child"]["pid"], info["grandchild"]["pid"]])
        assert all(s == "gone" for s in states.values()), f"Mode {mode} surviving descendants: {states}"


def test_case_d_parent_exits_before_child(tmp_path: Path) -> None:
    script = _write_tree_script(tmp_path)
    pid_dir = tmp_path / "case_d"
    pid_dir.mkdir()
    res = run_bounded_command(
        [sys.executable, str(script), "parent_exits_early", str(pid_dir), "parent"],
        cwd=tmp_path,
        policy=ExecutionPolicy(timeout_seconds=10.0, allowed_working_dir=str(tmp_path)),
    )
    assert res.exit_code == 0 and not res.timed_out
    info = _wait_pids_published(pid_dir)
    states = _wait_gone([info["parent"]["pid"], info["child"]["pid"], info["grandchild"]["pid"]])
    assert all(s == "gone" for s in states.values()), f"Orphaned descendants survived parent exit: {states}"


def test_case_f_concurrent_supervised_workloads(tmp_path: Path) -> None:
    script = _write_tree_script(tmp_path)
    dirs = [tmp_path / "conc_1", tmp_path / "conc_2"]
    for d in dirs:
        d.mkdir()
    results = [None, None]
    def worker(idx: int):
        results[idx] = run_bounded_command(
            [sys.executable, str(script), "hang", str(dirs[idx]), "parent"],
            cwd=tmp_path,
            policy=ExecutionPolicy(timeout_seconds=2.0, allowed_working_dir=str(tmp_path)),
        )
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert all(r is not None and r.timed_out for r in results)
    all_pids = []
    for d in dirs:
        info = _wait_pids_published(d)
        all_pids.extend([info["parent"]["pid"], info["child"]["pid"], info["grandchild"]["pid"]])
    states = _wait_gone(all_pids)
    assert all(s == "gone" for s in states.values()), f"Concurrent survivors: {states}"
