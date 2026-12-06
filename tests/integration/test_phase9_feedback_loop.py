"""Integration tests: complete agent feedback loop (repair + regression) across DB & CLI domains."""

import shutil
from pathlib import Path

import pytest

from utavo.gateway.contracts import DetailLevel
from utavo.gateway.service import AgentGateway
from utavo.persistence.database import Database


def _write_ulvo_project(root: Path, name: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".ulvo").mkdir(exist_ok=True)
    (root / ".ulvo" / "manifest.toml").write_text(
        f'schema_version = 1\n\n[project]\nname = "{name}"\nversion = "0.1.0"\necosystem = "python"\n\n'
        '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61.0"]\nbuild-backend = "setuptools.build_meta"\n\n'
        f'[project]\nname = "{name}"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n'
        'dependencies = ["pytest>=8.0"]\n',
        encoding="utf-8",
    )
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_l4.py").write_text("def test_l4_ok():\n    assert 2 + 2 == 4\n", encoding="utf-8")


def _write_db_module(root: Path, *, break_rollback: bool = False, break_constraints: bool = False) -> None:
    rb_sql = "COMMIT" if break_rollback else "ROLLBACK"
    extra_c = "if o == 'insert' and r.get('id') == 1 and False: pass\n"
    if break_constraints:
        # Silently swallow IntegrityError as ok to introduce a constraint regression
        exc_block = "except sqlite3.IntegrityError: res.append({'status':'ok'})"
    else:
        exc_block = "except sqlite3.IntegrityError as e: res.append({'status':'error','error_kind':'constraint','message':str(e)})"
    (root / "demo_db.py").write_text(
        "import sqlite3\n"
        "def run_session(ops, path):\n"
        "    c = sqlite3.connect(path, isolation_level=None); res = []\n"
        "    for s in ops:\n"
        "        o = s['op']\n"
        "        try:\n"
        "            if o == 'create_table': c.execute(f\"CREATE TABLE {s['table']} ({', '.join(s['columns'])})\"); res.append({'status':'ok'})\n"
        "            elif o == 'insert': r = s['row']; c.execute(f\"INSERT INTO {s['table']} ({', '.join(r.keys())}) VALUES ({', '.join('?' for _ in r)})\", list(r.values())); res.append({'status':'ok'})\n"
        "            elif o == 'select_all': res.append({'status':'ok','rows':[list(x) for x in c.execute(f\"SELECT * FROM {s['table']} ORDER BY {s['order_by']}\").fetchall()]})\n"
        "            elif o == 'update': c.execute(f\"UPDATE {s['table']} SET {', '.join(f'{k}=?' for k in s['set'])} WHERE id=?\", list(s['set'].values())+[s['where_id']]); res.append({'status':'ok'})\n"
        "            elif o == 'delete': c.execute(f\"DELETE FROM {s['table']} WHERE id=?\", [s['where_id']]); res.append({'status':'ok'})\n"
        "            elif o == 'begin': c.execute('BEGIN'); res.append({'status':'ok'})\n"
        "            elif o == 'commit': c.execute('COMMIT'); res.append({'status':'ok'})\n"
        f"            elif o == 'rollback': c.execute('{rb_sql}'); res.append({{'status':'ok'}})\n"
        "            elif o == 'reconnect': c.close(); c = sqlite3.connect(path, isolation_level=None); res.append({'status':'ok'})\n"
        f"        {exc_block}\n"
        "    c.close(); return {'results': res}\n",
        encoding="utf-8",
    )


def _write_cli_module(root: Path, *, break_invalid_exit: bool = False) -> None:
    inv_code = "0" if break_invalid_exit else "2"
    (root / "demo_cli.py").write_text(
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '--help' in args:\n"
        "    print('Usage: demo_cli [OPTIONS]\\n  --version\\n  --help'); sys.exit(0)\n"
        "if '--version' in args:\n"
        "    print('demo_cli 1.0.0'); sys.exit(0)\n"
        f"print('Error: unknown flag', file=sys.stderr); sys.exit({inv_code})\n",
        encoding="utf-8",
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_complete_agent_feedback_loop_repair_and_regression_across_db_and_cli(tmp_path: Path):
    # --- DOMAIN 1: Relational Database (Defect -> Inspect -> Repair -> Retest -> Partial Status -> Full -> Compare -> Regression) ---
    db_root = tmp_path / "db_ws"
    _write_ulvo_project(db_root, "db_ws")
    _write_db_module(db_root, break_rollback=True, break_constraints=False)

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    p_db = gw.project_service.register(name="feedback-db", path=db_root)
    defn = gw.testing_service.create_definition("l4", adapter="pytest", target_pattern="tests/test_l4.py")
    gw.testing_service.register_suite(p_db.id, defn.id, name="db-l4", approved=True)
    gw.qualification_service.classify_project(
        p_db.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "demo_db", "callable": "run_session"}},
            }
        },
    )

    # 1. Initial full verification -> fails rollback
    plan1 = gw.resolve_verification_plan(str(p_db.id), detail=DetailLevel.COMPACT)
    run1 = gw.execute_approved_plan(str(p_db.id), plan_id=plan1.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert run1.ok and run1.result["overall_verdict"] == "not_accepted"

    # 2. Retrieve compact classified failures
    fails1 = gw.get_failures(run1.run_id, run_kind="verification")
    assert fails1.ok and fails1.result["total_failures"] == 1
    assert fails1.result["failures"][0]["requirement_id"] == "db.relational.transaction_rollback"
    assert fails1.result["failures"][0]["category"] == "requirement_failure"

    # 3. Apply controlled repair
    _write_db_module(db_root, break_rollback=False, break_constraints=False)

    # 4. Resolve targeted retest plan (only failed req + prerequisite closure)
    rplan = gw.resolve_retest_plan(str(p_db.id), source_run_id=run1.run_id, detail=DetailLevel.COMPACT)
    assert rplan.ok and rplan.result["ready_for_approval"] is True
    assert "db.relational.transaction_rollback" in rplan.result["effective_requirement_ids"]
    assert len(rplan.result["untested_requirement_ids"]) >= 1

    # 5. Execute approved targeted retest -> partial success, NOT full acceptance
    rrun = gw.execute_retest(
        str(p_db.id), retest_plan_id=rplan.plan_id, approved=True, source_run_id=run1.run_id
    )
    assert rrun.ok
    assert rrun.result["partial_verdict"] == "targeted_passed_full_verification_required"
    assert rrun.result["full_verification_required"] is True

    # 6. Status confirms partial retest does NOT upgrade product to accepted
    st_partial = gw.get_verification_status(str(p_db.id))
    assert st_partial.ok
    assert st_partial.result["product_accepted"] is False
    assert st_partial.result["full_verification_required"] is True

    # 7. Full verification executes -> accepted
    plan2 = gw.resolve_verification_plan(str(p_db.id), detail=DetailLevel.COMPACT)
    run2 = gw.execute_approved_plan(str(p_db.id), plan_id=plan2.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert run2.ok and run2.result["overall_verdict"] == "accepted"

    # 8. Historical comparison identifies repaired requirement
    comp_fix = gw.compare_runs(run1.run_id, run2.run_id, run_kind="verification", detail=DetailLevel.COMPACT)
    assert comp_fix.ok
    assert comp_fix.result["overall_verdict_transition"] == "not_accepted->accepted"
    assert comp_fix.result["repaired_requirements"] == ["db.relational.transaction_rollback"]
    assert comp_fix.result["newly_failed_requirements"] == []

    # 9. Regression scenario: introduce constraint enforcement defect
    _write_db_module(db_root, break_rollback=False, break_constraints=True)
    run3 = gw.execute_approved_plan(str(p_db.id), plan_id=plan2.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert run3.ok and run3.result["overall_verdict"] == "not_accepted"
    comp_reg = gw.compare_runs(run2.run_id, run3.run_id, run_kind="verification", detail=DetailLevel.COMPACT)
    assert comp_reg.ok
    assert comp_reg.result["overall_verdict_transition"] == "accepted->not_accepted"
    assert "db.relational.constraint_enforcement" in comp_reg.result["newly_failed_requirements"]

    # --- DOMAIN 2: CLI Application (Defect -> Repair -> Targeted Retest -> Full -> Compare) ---
    cli_root = tmp_path / "cli_ws"
    _write_ulvo_project(cli_root, "cli_ws")
    _write_cli_module(cli_root, break_invalid_exit=True)
    p_cli = gw.project_service.register(name="feedback-cli", path=cli_root)
    gw.testing_service.register_suite(p_cli.id, defn.id, name="cli-l4", approved=True)
    gw.qualification_service.classify_project(
        p_cli.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python",
            "benign_args": ["demo_cli.py", "--version"],
            "help_args": ["demo_cli.py", "--help"],
            "invalid_args": ["demo_cli.py", "--bogus"],
        },
    )

    c_plan = gw.resolve_verification_plan(str(p_cli.id), detail=DetailLevel.COMPACT)
    c_run1 = gw.execute_approved_plan(str(p_cli.id), plan_id=c_plan.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert c_run1.ok and c_run1.result["overall_verdict"] == "not_accepted"

    _write_cli_module(cli_root, break_invalid_exit=False)
    c_rplan = gw.resolve_retest_plan(str(p_cli.id), source_run_id=c_run1.run_id)
    assert c_rplan.ok and len(c_rplan.result["untested_requirement_ids"]) >= 1
    c_rrun = gw.execute_retest(str(p_cli.id), retest_plan_id=c_rplan.plan_id, approved=True, source_run_id=c_run1.run_id)
    assert c_rrun.ok and c_rrun.result["partial_verdict"] == "targeted_passed_full_verification_required"

    c_run2 = gw.execute_approved_plan(str(p_cli.id), plan_id=c_plan.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert c_run2.ok and c_run2.result["overall_verdict"] == "accepted"
    c_comp = gw.compare_runs(c_run1.run_id, c_run2.run_id, run_kind="verification")
    assert c_comp.ok and c_comp.result["overall_verdict_transition"] == "not_accepted->accepted"
    assert len(c_comp.result["repaired_requirements"]) >= 1
