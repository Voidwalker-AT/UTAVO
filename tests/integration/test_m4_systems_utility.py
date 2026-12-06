"""Milestone 4 integration tests for systems.utility qualification (positive, defective, path-escape block)."""

import shutil
from pathlib import Path

import pytest

from utavo.gateway.contracts import DetailLevel
from utavo.gateway.service import AgentGateway
from utavo.persistence.database import Database


UTILITY_SOURCE = '''"""Disposable system utility fixture for UTAVO Milestone 4."""
import os
import subprocess
import sys
import time
from pathlib import Path


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    work_dir = Path(os.environ.get("UTAVO_DISPOSABLE_DIR", "."))
    if "--bad-arg" in args:
        print("ERROR: unsupported flag --bad-arg", file=sys.stderr)
        return 2

    out_path = work_dir / "output.txt"
    if "--non-idempotent" in args:
        out_path.write_text(f"ts={time.time_ns()}\\n", encoding="utf-8")
    else:
        out_path.write_text("deterministic-artifact=ok\\n", encoding="utf-8")

    # Spawn a short-lived owned child process and wait for it to finish cleanly
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.05)"])
    (work_dir / "child.pid").write_text(str(child.pid), encoding="utf-8")
    child.wait(timeout=5.0)
    print("UTILITY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _write_utility_project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{root.name}"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    ulvo_dir = root / ".ulvo"
    ulvo_dir.mkdir(exist_ok=True)
    (ulvo_dir / "manifest.toml").write_text(
        f'schema_version = 1\n\n[project]\nname = "{root.name}"\nversion = "0.1.0"\necosystem = "python"\n\n[runtimes]\npython = ">=3.11"\n',
        encoding="utf-8",
    )
    (root / "sys_util.py").write_text(UTILITY_SOURCE, encoding="utf-8")


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_systems_utility_positive_defective_and_escape_block(tmp_path: Path):
    proj_dir = tmp_path / "demo_util"
    _write_utility_project(proj_dir)

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="demo-sys-util", path=proj_dir)

    # 1. Conforming utility qualifies
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.utility"],
        contract={
            "utility_binding": {
                "command": ["python", "sys_util.py"],
                "invalid_command": ["python", "sys_util.py", "--bad-arg"],
                "expected_output": "output.txt",
                "child_pid_file": "child.pid",
            }
        },
    )
    p1 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex1 = gw.execute_approved_plan(str(proj.id), plan_id=p1.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex1.ok and ex1.result["overall_verdict"] == "accepted"
    assert ex1.result["qualification_verdict"] == "qualified"

    # 2. Defective non-idempotent utility fails idempotency requirement
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.utility"],
        contract={
            "utility_binding": {
                "command": ["python", "sys_util.py", "--non-idempotent"],
                "invalid_command": ["python", "sys_util.py", "--bad-arg"],
                "expected_output": "output.txt",
                "child_pid_file": "child.pid",
            }
        },
    )
    p2 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex2 = gw.execute_approved_plan(str(proj.id), plan_id=p2.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex2.ok and ex2.result["qualification_verdict"] == "not_qualified"
    fails = gw.get_failures(ex2.run_id)
    assert fails.ok and any(
        f["requirement_id"] == "systems.utility.idempotent_repeat_execution"
        for f in fails.result["failures"]
    )

    # 3. Path traversal in expected_output is strictly blocked
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.utility"],
        contract={
            "utility_binding": {
                "command": ["python", "sys_util.py"],
                "invalid_command": ["python", "sys_util.py", "--bad-arg"],
                "expected_output": "../escaped.txt",
            }
        },
    )
    p3 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex3 = gw.execute_approved_plan(str(proj.id), plan_id=p3.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex3.ok and ex3.result["overall_verdict"] == "blocked"


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_systems_utility_adapter_enforces_timeout_and_bounded_output_in_production(tmp_path: Path):
    proj_dir = tmp_path / "noisy_hang_util"
    _write_utility_project(proj_dir)
    (proj_dir / "hang_or_spam.py").write_text(
        "import os, sys, time, pathlib\n"
        "if '--hang' in sys.argv:\n"
        "    time.sleep(30)\n"
        "sys.stdout.write('X' * 400000)\n"
        "d = pathlib.Path(os.environ.get('UTAVO_DISPOSABLE_DIR', '.'))\n"
        "(d / 'output.txt').write_text('ok\\n', encoding='utf-8')\n"
        "if '--bad' in sys.argv:\n"
        "    print('ERR', file=sys.stderr)\n"
        "    raise SystemExit(2)\n",
        encoding="utf-8",
    )
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="policy-prod-util", path=proj_dir)

    # 1. Excessive output (>256 KiB) succeeds cleanly with bounded capture (no OOM/crash)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.utility"],
        contract={
            "utility_binding": {
                "command": ["python", "hang_or_spam.py"],
                "invalid_command": ["python", "hang_or_spam.py", "--bad"],
                "expected_output": "output.txt",
            }
        },
    )
    p1 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex1 = gw.execute_approved_plan(str(proj.id), plan_id=p1.plan_id, approved=True, timeout_seconds=15.0, detail=DetailLevel.COMPACT)
    assert ex1.ok and ex1.result["qualification_verdict"] == "qualified"

    # 2. Hanging utility is cleanly terminated by run_bounded_command (no uncaught TimeoutExpired)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.utility"],
        contract={
            "utility_binding": {
                "command": ["python", "hang_or_spam.py", "--hang"],
                "invalid_command": ["python", "hang_or_spam.py", "--bad"],
                "expected_output": "output.txt",
            }
        },
    )
    p2 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex2 = gw.execute_approved_plan(str(proj.id), plan_id=p2.plan_id, approved=True, timeout_seconds=2.5, detail=DetailLevel.COMPACT)
    assert ex2.ok and ex2.result["qualification_verdict"] == "not_qualified"
