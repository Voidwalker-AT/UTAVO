"""Milestone 3 integration tests for desktop app and background service lifecycle qualification."""

import shutil
from pathlib import Path

import pytest

from utavo.gateway.service import AgentGateway
from utavo.gateway.contracts import DetailLevel
from utavo.persistence.database import Database


DESKTOP_APP_SOURCE = '''"""Headless desktop-style application fixture for lifecycle qualification."""
import os
import signal
import sys
import time
from pathlib import Path


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if "--bad-config" in args:
        if "--silent-bad" in args:
            return 0
        print("ERROR: invalid configuration supplied", file=sys.stderr)
        return 2

    ready_path = Path(".utavo_ready")
    ready_path.write_text(f"READY\\nPID={os.getpid()}\\n", encoding="utf-8")

    stopping = False

    def _stop(_sig, _frame):
        nonlocal stopping
        stopping = True

    try:
        signal.signal(signal.SIGTERM, _stop)
    except Exception:
        pass

    deadline = time.monotonic() + 20.0
    while not stopping and time.monotonic() < deadline:
        time.sleep(0.05)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


BG_SERVICE_SOURCE = '''"""Disposable background service fixture for lifecycle qualification."""
import os
import signal
import sys
import time
from pathlib import Path


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    unhealthy = "--unhealthy" in args
    ready_path = Path(".utavo_ready")
    marker = "READY\\nUNHEALTHY\\n" if unhealthy else "READY\\nHEALTHY\\n"
    ready_path.write_text(marker + f"PID={os.getpid()}\\n", encoding="utf-8")

    stopping = False

    def _stop(_sig, _frame):
        nonlocal stopping
        stopping = True

    try:
        signal.signal(signal.SIGTERM, _stop)
    except Exception:
        pass

    deadline = time.monotonic() + 20.0
    while not stopping and time.monotonic() < deadline:
        time.sleep(0.05)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _write_fixture(root: Path, script_name: str, source: str) -> None:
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
    (root / script_name).write_text(source, encoding="utf-8")


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_desktop_application_qualification_passes_and_catches_invalid_config_defect(tmp_path: Path):
    proj_dir = tmp_path / "demo_desktop"
    _write_fixture(proj_dir, "desktop_app.py", DESKTOP_APP_SOURCE)

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="demo-desktop", path=proj_dir)

    # 1. Conforming desktop app qualifies
    gw.qualification_service.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.desktop_application"],
        contract={
            "lifecycle_binding": {
                "start_command": ["python", "desktop_app.py"],
                "invalid_config_command": ["python", "desktop_app.py", "--bad-config"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
            }
        },
    )
    plan1 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex1 = gw.execute_approved_plan(str(proj.id), plan_id=plan1.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex1.ok and ex1.result["overall_verdict"] == "accepted"
    assert ex1.result["qualification_verdict"] == "qualified"

    # 2. Defective desktop app that silently succeeds on invalid config fails qualification
    gw.qualification_service.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.desktop_application"],
        contract={
            "lifecycle_binding": {
                "start_command": ["python", "desktop_app.py"],
                "invalid_config_command": ["python", "desktop_app.py", "--bad-config", "--silent-bad"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
            }
        },
    )
    plan2 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex2 = gw.execute_approved_plan(str(proj.id), plan_id=plan2.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex2.ok and ex2.result["qualification_verdict"] == "not_qualified"
    fails = gw.get_failures(ex2.run_id)
    assert fails.ok and any(
        f["requirement_id"] == "lifecycle.desktop.invalid_config_handling"
        for f in fails.result["failures"]
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_background_service_qualification_passes_and_catches_unhealthy_service(tmp_path: Path):
    proj_dir = tmp_path / "demo_service"
    _write_fixture(proj_dir, "bg_service.py", BG_SERVICE_SOURCE)

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="demo-service", path=proj_dir)

    # 1. Conforming background service qualifies (startup, health, shutdown, restart)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.background_service"],
        contract={
            "lifecycle_binding": {
                "start_command": ["python", "bg_service.py"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
                "health_marker": "HEALTHY",
            }
        },
    )
    plan1 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex1 = gw.execute_approved_plan(str(proj.id), plan_id=plan1.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex1.ok and ex1.result["overall_verdict"] == "accepted"
    assert ex1.result["qualification_verdict"] == "qualified"

    # 2. Defective service without healthy marker fails health observation
    gw.qualification_service.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.background_service"],
        contract={
            "lifecycle_binding": {
                "start_command": ["python", "bg_service.py", "--unhealthy"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
                "health_marker": "HEALTHY",
            }
        },
    )
    plan2 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex2 = gw.execute_approved_plan(str(proj.id), plan_id=plan2.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex2.ok and ex2.result["qualification_verdict"] == "not_qualified"
    fails = gw.get_failures(ex2.run_id)
    assert fails.ok and any(
        f["requirement_id"] == "lifecycle.service.health_observation"
        for f in fails.result["failures"]
    )
