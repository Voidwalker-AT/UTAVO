"""Integration tests for UTAVO Phase 7 universal verification pipeline & relational database domain."""

import shutil
from pathlib import Path

import pytest

from utavo.models.qualification import QualificationVerdict, RequirementVerdict
from utavo.models.verification import (
    L4VerificationVerdict,
    OverallVerificationVerdict,
    VerificationPolicy,
)
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService
from utavo.services.testing_service import TestingService
from utavo.services.verification_service import VerificationService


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


def _write_universal_fixtures(root: Path) -> None:
    """Write conforming & defective SQLite-backed DB modules, DL inference module, and L4 pytest files."""
    (root / "sqlite_db_product.py").write_text(
        "import sqlite3\n"
        "def _exec(operations, scratch_db_path, mode='ok'):\n"
        "    conn = sqlite3.connect(scratch_db_path, isolation_level=None)\n"
        "    results = []\n"
        "    for step in operations:\n"
        "        op = step['op']\n"
        "        try:\n"
        "            if op == 'create_table':\n"
        "                cols = ', '.join(step['columns'])\n"
        "                conn.execute(f\"CREATE TABLE {step['table']} ({cols})\")\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'insert':\n"
        "                row = step['row']\n"
        "                cols = ', '.join(row.keys())\n"
        "                q = ', '.join('?' for _ in row)\n"
        "                conn.execute(f\"INSERT INTO {step['table']} ({cols}) VALUES ({q})\", list(row.values()))\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'select_all':\n"
        "                rows = [list(r) for r in conn.execute(f\"SELECT * FROM {step['table']} ORDER BY {step['order_by']}\").fetchall()]\n"
        "                if mode == 'wrong_select' and rows:\n"
        "                    rows[0][-1] = -9999\n"
        "                results.append({'status': 'ok', 'rows': rows})\n"
        "            elif op == 'update':\n"
        "                if mode != 'skip_update':\n"
        "                    sets = ', '.join(f'{k} = ?' for k in step['set'])\n"
        "                    conn.execute(f\"UPDATE {step['table']} SET {sets} WHERE id = ?\", list(step['set'].values()) + [step['where_id']])\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'delete':\n"
        "                conn.execute(f\"DELETE FROM {step['table']} WHERE id = ?\", [step['where_id']])\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'begin':\n"
        "                conn.execute('BEGIN')\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'commit':\n"
        "                conn.execute('COMMIT')\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'rollback':\n"
        "                if mode == 'broken_rollback':\n"
        "                    conn.execute('COMMIT')\n"
        "                else:\n"
        "                    conn.execute('ROLLBACK')\n"
        "                results.append({'status': 'ok'})\n"
        "            elif op == 'reconnect':\n"
        "                conn.close()\n"
        "                conn = sqlite3.connect(scratch_db_path, isolation_level=None)\n"
        "                results.append({'status': 'ok'})\n"
        "        except sqlite3.IntegrityError as exc:\n"
        "            results.append({'status': 'error', 'error_kind': 'constraint', 'message': str(exc)})\n"
        "    conn.close()\n"
        "    if mode == 'incomplete':\n"
        "        return {'results': results[:-1]}\n"
        "    if mode == 'self_report_only':\n"
        "        return {'passed': True}\n"
        "    return {'results': results}\n"
        "def run_ok(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'ok')\n"
        "def run_wrong_select(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'wrong_select')\n"
        "def run_skip_update(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'skip_update')\n"
        "def run_broken_rollback(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'broken_rollback')\n"
        "def run_incomplete(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'incomplete')\n"
        "def run_self_report(operations, scratch_db_path): return _exec(operations, scratch_db_path, 'self_report_only')\n",
        encoding="utf-8",
    )

    (root / "dl_inf_product.py").write_text(
        "def forward_ok(model, x):\n"
        "    cur = x\n"
        "    for ly in model['layers']:\n"
        "        w, b, act = ly['weights'], ly['bias'], ly['activation']\n"
        "        if len(b) != len(w) or any(len(r) != len(w[0]) for r in cur): raise ValueError('shape')\n"
        "        fn = (lambda v: v if v > 0 else 0.0) if act == 'relu' else (lambda v: v)\n"
        "        cur = [[fn(bj + sum(a*c for a,c in zip(wj, row))) for wj, bj in zip(w, b)] for row in cur]\n"
        "    return cur\n"
        "def forward_broken(model, x):\n"
        "    return [[999.0 for _ in row] for row in x]\n",
        encoding="utf-8",
    )

    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_l4_pass.py").write_text(
        "def test_specialized_pass():\n    assert 2 + 2 == 4\n", encoding="utf-8"
    )
    (root / "tests" / "test_l4_fail.py").write_text(
        "def test_specialized_fail():\n    assert 2 + 2 == 5\n", encoding="utf-8"
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_database_qualification_positive_defective_and_multidomain(tmp_path: Path):
    proj_root = tmp_path / "universal_ws"
    _write_ulvo_project(proj_root, "universal_ws")
    _write_universal_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    proj = psvc.register(name="db-and-multi", path=proj_root)

    def _run_db(callable_name: str):
        qsvc.classify_project(
            project_id=proj.id,
            domains=["database"],
            categories=["database.relational_database"],
            contract={
                "binding": {
                    "binding_type": "python_callable",
                    "binding_version": "1.0",
                    "operations": {"db_session": {"module": "sqlite_db_product", "callable": callable_name}},
                }
            },
        )
        plan = qsvc.resolve_plan(proj.id)
        return qsvc.execute_qualification(proj.id, approved=True, expected_plan_id=plan.plan_id)

    # 1. Conforming relational database product -> QUALIFIED (8/8)
    r_ok = _run_db("run_ok")
    assert r_ok.verdict == QualificationVerdict.QUALIFIED
    assert len(r_ok.results) == 8
    assert all(r.verdict == RequirementVerdict.PASSED for r in r_ok.results)

    # 2. Defective DB fixtures
    for fn, exp_failed in [
        ("run_wrong_select", "db.relational.schema_and_insert"),
        ("run_skip_update", "db.relational.update_and_delete"),
        ("run_broken_rollback", "db.relational.transaction_rollback"),
        ("run_incomplete", "db.relational.schema_and_insert"),
        ("run_self_report", "db.relational.schema_and_insert"),
    ]:
        r_bad = _run_db(fn)
        assert r_bad.verdict == QualificationVerdict.NOT_QUALIFIED, fn
        by_id = {r.requirement_id: r.verdict for r in r_bad.results}
        assert by_id[exp_failed] == RequirementVerdict.FAILED, (fn, by_id)

    # 3. Multi-domain classification: database.relational_database + deep_learning.inference_engine
    qsvc.classify_project(
        project_id=proj.id,
        domains=["database", "deep_learning"],
        categories=["database.relational_database", "deep_learning.inference_engine"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "db_session": {"module": "sqlite_db_product", "callable": "run_ok"},
                    "forward": {"module": "dl_inf_product", "callable": "forward_ok"},
                },
            }
        },
    )
    p_multi_ok = qsvc.resolve_plan(proj.id)
    r_multi_ok = qsvc.execute_qualification(proj.id, approved=True, expected_plan_id=p_multi_ok.plan_id)
    assert r_multi_ok.verdict == QualificationVerdict.QUALIFIED

    # Multi-domain with 1 passing profile (DB) and 1 failing profile (DL inference) -> MUST NOT QUALIFY
    qsvc.classify_project(
        project_id=proj.id,
        domains=["database", "deep_learning"],
        categories=["database.relational_database", "deep_learning.inference_engine"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "db_session": {"module": "sqlite_db_product", "callable": "run_ok"},
                    "forward": {"module": "dl_inf_product", "callable": "forward_broken"},
                },
            }
        },
    )
    p_multi_bad = qsvc.resolve_plan(proj.id)
    r_multi_bad = qsvc.execute_qualification(proj.id, approved=True, expected_plan_id=p_multi_bad.plan_id)
    assert r_multi_bad.verdict == QualificationVerdict.NOT_QUALIFIED


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_consolidated_verification_scenarios_a_through_e_across_db_and_dl(tmp_path: Path):
    proj_root = tmp_path / "pipeline_ws"
    _write_ulvo_project(proj_root, "pipeline_ws")
    _write_universal_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    tsvc = TestingService(db, project_service=psvc, evidence_root=tmp_path / "ev")
    vsvc = VerificationService(
        db, project_service=psvc, qualification_service=qsvc, testing_service=tsvc
    )

    proj = psvc.register(name="pipeline-demo", path=proj_root)
    d_pass = tsvc.create_definition("l4-pass-def", adapter="pytest", target_pattern="tests/test_l4_pass.py")
    d_fail = tsvc.create_definition("l4-fail-def", adapter="pytest", target_pattern="tests/test_l4_fail.py")
    s_pass = tsvc.register_suite(proj.id, d_pass.id, name="suite-pass", approved=True)
    s_fail = tsvc.register_suite(proj.id, d_fail.id, name="suite-fail", approved=True)
    s_unapproved = tsvc.register_suite(proj.id, d_pass.id, name="suite-unapproved", approved=False)

    # --- Scenario A (Database): qual PASS + L4 PASS -> ACCEPTED ---
    qsvc.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "sqlite_db_product", "callable": "run_ok"}},
            }
        },
    )
    p_a_db = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_pass.id])
    r_a_db = vsvc.execute_verification(
        proj.id, approved=True, expected_plan_id=p_a_db.consolidated_plan_id, suite_ids=[s_pass.id]
    )
    assert r_a_db.overall_verdict == OverallVerificationVerdict.ACCEPTED
    assert r_a_db.qualification_verdict == QualificationVerdict.QUALIFIED
    assert r_a_db.l4_verdict == L4VerificationVerdict.PASSED
    assert r_a_db.qualification_run_id is not None
    assert len(r_a_db.l4_run_ids) == 1

    # --- Scenario A (Deep Learning Inference): proves pipeline is domain-independent ---
    qsvc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.inference_engine"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"forward": {"module": "dl_inf_product", "callable": "forward_ok"}},
            }
        },
    )
    p_a_dl = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_pass.id])
    r_a_dl = vsvc.execute_verification(
        proj.id, approved=True, expected_plan_id=p_a_dl.consolidated_plan_id, suite_ids=[s_pass.id]
    )
    assert r_a_dl.overall_verdict == OverallVerificationVerdict.ACCEPTED
    assert r_a_dl.qualification_verdict == QualificationVerdict.QUALIFIED
    assert r_a_dl.l4_verdict == L4VerificationVerdict.PASSED

    # --- Scenario B: qual PASS + L4 FAIL -> NOT_ACCEPTED ---
    p_b = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_fail.id])
    r_b = vsvc.execute_verification(
        proj.id, approved=True, expected_plan_id=p_b.consolidated_plan_id, suite_ids=[s_fail.id]
    )
    assert r_b.qualification_verdict == QualificationVerdict.QUALIFIED
    assert r_b.l4_verdict == L4VerificationVerdict.FAILED
    assert r_b.overall_verdict == OverallVerificationVerdict.NOT_ACCEPTED

    # --- Scenario C: qual FAIL + qualification_first -> L4 BLOCKED, NOT_ACCEPTED ---
    qsvc.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "sqlite_db_product", "callable": "run_broken_rollback"}},
            }
        },
    )
    p_c = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_pass.id], policy=VerificationPolicy.QUALIFICATION_FIRST)
    r_c = vsvc.execute_verification(
        proj.id,
        approved=True,
        expected_plan_id=p_c.consolidated_plan_id,
        suite_ids=[s_pass.id],
        policy=VerificationPolicy.QUALIFICATION_FIRST,
    )
    assert r_c.qualification_verdict == QualificationVerdict.NOT_QUALIFIED
    assert r_c.l4_verdict == L4VerificationVerdict.BLOCKED
    assert r_c.l4_run_ids == []
    assert r_c.overall_verdict == OverallVerificationVerdict.NOT_ACCEPTED

    # --- Scenario D: qual FAIL + diagnostic_continue -> L4 RUNS & PASSES, overall STILL NOT_ACCEPTED ---
    p_d = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_pass.id], policy=VerificationPolicy.DIAGNOSTIC_CONTINUE)
    r_d = vsvc.execute_verification(
        proj.id,
        approved=True,
        expected_plan_id=p_d.consolidated_plan_id,
        suite_ids=[s_pass.id],
        policy=VerificationPolicy.DIAGNOSTIC_CONTINUE,
    )
    assert r_d.qualification_verdict == QualificationVerdict.NOT_QUALIFIED
    assert r_d.l4_verdict == L4VerificationVerdict.PASSED
    assert len(r_d.l4_run_ids) == 1
    assert r_d.overall_verdict == OverallVerificationVerdict.NOT_ACCEPTED

    # --- Scenario E: Unapproved suite / stale plan_id -> BLOCKED ---
    p_e = vsvc.resolve_consolidated_plan(proj.id, suite_ids=[s_unapproved.id])
    r_e = vsvc.execute_verification(
        proj.id, approved=True, expected_plan_id=p_e.consolidated_plan_id, suite_ids=[s_unapproved.id]
    )
    assert r_e.overall_verdict == OverallVerificationVerdict.BLOCKED

    r_stale = vsvc.execute_verification(
        proj.id, approved=True, expected_plan_id="stale_plan_id", suite_ids=[s_pass.id]
    )
    assert r_stale.overall_verdict == OverallVerificationVerdict.BLOCKED

    # --- Historical retrieval & persistence preservation ---
    reloaded = vsvc.get_run(r_a_db.id)
    assert reloaded.overall_verdict == OverallVerificationVerdict.ACCEPTED
    assert reloaded.qualification_run_id == r_a_db.qualification_run_id
    assert len(vsvc.list_runs(project_id=proj.id)) == 7
    assert len(qsvc.list_runs(project_id=proj.id)) >= 5
