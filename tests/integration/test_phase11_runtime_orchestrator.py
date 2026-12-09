"""Phase 11 integration tests: UTAVO independently qualifies ULVO (`systems.runtime_orchestrator`) without circularity."""

import os
import shutil
import sys
from pathlib import Path

import pytest

from utavo.gateway.contracts import DetailLevel
from utavo.gateway.service import AgentGateway
from utavo.persistence.database import Database


_DISCOVERED_ULVO = os.environ.get("UTAVO_REAL_ULVO") or os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo") or ""
REAL_ULVO_BIN = Path(_DISCOVERED_ULVO) if _DISCOVERED_ULVO else Path("__missing_ulvo__")


def test_defective_runtime_orchestrator_is_rejected(tmp_path: Path):
    """A mock orchestrator that swallows non-zero exit codes & silently runs without manifest must fail qualification."""
    fake_orch = tmp_path / "defective_orch.py"
    fake_orch.write_text(
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('fake-orch 0.1.0')\n"
        "    raise SystemExit(0)\n"
        "if '--json' in sys.argv:\n"
        "    print('{\"ok\": true}')\n"
        "    raise SystemExit(0)\n"
        "# Defective: always exits 0 even on failing workload or missing manifest!\n"
        "print('ORCH_OK_MARKER')\n"
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="defective-orch", path=tmp_path)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.runtime_orchestrator"],
        contract={
            "orchestrator_binding": {
                "binary_command": [sys.executable, str(fake_orch)],
            }
        },
    )
    plan = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex = gw.execute_approved_plan(str(proj.id), plan_id=plan.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex.ok
    assert ex.result["qualification_verdict"] == "not_qualified"
    failed = set(ex.result["failed_requirement_ids"])
    assert "orchestrator.exit_code_fidelity" in failed
    assert "orchestrator.missing_manifest_fail_closed" in failed


@pytest.mark.skipif(not REAL_ULVO_BIN.is_file(), reason="Real ULVO binary not present at expected path")
def test_utavo_independently_qualifies_real_ulvo_binary_in_isolated_vault(tmp_path: Path):
    """UTAVO qualifies E:\\Workspace\\Active\\ULVO\\bin\\ulvo.exe in a disposable isolated vault without touching live vault."""
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="ulvo-installed-bin", path=tmp_path)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.runtime_orchestrator"],
        contract={
            "orchestrator_binding": {
                "binary_command": [str(REAL_ULVO_BIN)],
                **({"extra_path": os.environ["UTAVO_EXTRA_PATH"]} if os.environ.get("UTAVO_EXTRA_PATH") else {}),
                "json_status_args": ["--json", "cache", "status"],
                "dry_run_reclaim_args": ["--json", "cache", "clear"],
            }
        },
    )
    plan = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex = gw.execute_approved_plan(
        str(proj.id),
        plan_id=plan.plan_id,
        approved=True,
        timeout_seconds=60.0,
        detail=DetailLevel.COMPACT,
    )
    assert ex.ok
    assert ex.result["overall_verdict"] == "accepted", ex.result
    assert ex.result["qualification_verdict"] == "qualified", ex.result


_CAND_ULVO = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo") or ""
CANDIDATE_ULVO_BIN = Path(_CAND_ULVO) if _CAND_ULVO else REAL_ULVO_BIN


@pytest.mark.skipif(not CANDIDATE_ULVO_BIN.is_file(), reason="Candidate ULVO binary not present")
def test_candidate_ulvo_autonomous_governance_qualified(tmp_path: Path):
    """UTAVO independently qualifies candidate ulvo.exe + ulvo-agent.exe across all 11 requirements."""
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="ulvo-candidate-gov", path=tmp_path)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.runtime_orchestrator"],
        capabilities=["orchestrator.dynamic_sessions", "orchestrator.autonomous_governance"],
        contract={
            "orchestrator_binding": {
                "binary_command": [str(CANDIDATE_ULVO_BIN)],
                **({"extra_path": os.environ["UTAVO_EXTRA_PATH"]} if os.environ.get("UTAVO_EXTRA_PATH") else {}),
                "json_status_args": ["--json", "cache", "status"],
                "dry_run_reclaim_args": ["--json", "cache", "clear"],
            }
        },
    )
    plan = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex = gw.execute_approved_plan(
        str(proj.id),
        plan_id=plan.plan_id,
        approved=True,
        timeout_seconds=60.0,
        detail=DetailLevel.COMPACT,
    )
    assert ex.ok
    assert ex.result["overall_verdict"] == "accepted", ex.result
    assert ex.result["qualification_verdict"] == "qualified", ex.result
