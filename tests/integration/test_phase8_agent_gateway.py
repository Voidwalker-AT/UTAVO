"""Integration tests: deterministic scripted agent client across CLI & Database domains + efficiency metrics."""

import json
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


def _write_multidomain_fixtures(root: Path) -> None:
    # 1. Conforming CLI product
    (root / "agent_demo_cli.py").write_text(
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '--help' in args:\n"
        "    print('Usage: agent_demo_cli [OPTIONS]\\nOptions:\\n  --version  Show version\\n  --help     Show help')\n"
        "    sys.exit(0)\n"
        "if '--version' in args:\n"
        "    print('agent_demo_cli 1.0.0')\n"
        "    sys.exit(0)\n"
        "print('Error: unknown flag', file=sys.stderr)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    # 2. Conforming & defective SQLite DB product
    (root / "agent_demo_db.py").write_text(
        "import sqlite3\n"
        "def _run(ops, path, break_rb=False):\n"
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
        "            elif o == 'rollback': c.execute('COMMIT' if break_rb else 'ROLLBACK'); res.append({'status':'ok'})\n"
        "            elif o == 'reconnect': c.close(); c = sqlite3.connect(path, isolation_level=None); res.append({'status':'ok'})\n"
        "        except sqlite3.IntegrityError as e: res.append({'status':'error','error_kind':'constraint','message':str(e)})\n"
        "    c.close(); return {'results': res}\n"
        "def db_ok(ops, path): return _run(ops, path, False)\n"
        "def db_bad_rollback(ops, path): return _run(ops, path, True)\n",
        encoding="utf-8",
    )
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_demo_l4.py").write_text(
        "def test_l4_ok():\n    assert 3 * 3 == 9\n", encoding="utf-8"
    )


def run_scripted_agent_workflow(gw: AgentGateway, project_query: str) -> dict:
    """Deterministic 10-step scripted agent workflow exercising UAG operations."""
    caps = gw.discover_capabilities()
    assert caps.ok

    found = gw.find_project(query=project_query)
    assert found.ok and found.result["total_matches"] == 1
    pid = found.result["projects"][0]["id"]

    insp_proj = gw.inspect_project(pid, detail=DetailLevel.COMPACT)
    assert insp_proj.ok

    plan_compact = gw.resolve_verification_plan(pid, detail=DetailLevel.COMPACT)
    assert plan_compact.ok and plan_compact.plan_id

    plan_insp = gw.inspect_plan(pid)
    assert plan_insp.ok and plan_insp.result["approval_contract"]["can_execute_if_approved"]

    exec_resp = gw.execute_approved_plan(
        pid, plan_id=plan_compact.plan_id, approved=True, detail=DetailLevel.COMPACT
    )
    assert exec_resp.ok and exec_resp.run_id

    run_compact = gw.get_run(exec_resp.run_id, run_kind="verification", detail=DetailLevel.COMPACT)
    assert run_compact.ok

    failures = gw.get_failures(exec_resp.run_id, run_kind="verification")
    assert failures.ok

    qual_run_id = run_compact.result["qualification_run_id"]
    ev_list = gw.get_evidence(qual_run_id, artifact_id="list", run_kind="qualification")
    assert ev_list.ok and len(ev_list.result["available_artifacts"]) >= 1

    ev_excerpt = None
    if failures.result["failures"]:
        ref = failures.result["failures"][0]["evidence_ref"]
        ev_excerpt = gw.get_evidence(qual_run_id, artifact_id=ref, run_kind="qualification", max_bytes=1024)
        assert ev_excerpt.ok

    hist_full = gw.get_run(exec_resp.run_id, run_kind="verification", detail=DetailLevel.FULL)
    assert hist_full.ok

    return {
        "overall_verdict": run_compact.result["overall_verdict"],
        "compact_bytes": len(run_compact.model_dump_json().encode("utf-8")),
        "failures_bytes": len(failures.model_dump_json().encode("utf-8")),
        "full_bytes": len(hist_full.model_dump_json().encode("utf-8")),
        "failure_count": failures.result["total_failures"],
        "evidence_bytes": ev_excerpt.result["bytes_returned"] if ev_excerpt else 0,
    }


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_scripted_agent_workflow_across_cli_and_database_domains(tmp_path: Path):
    proj_root = tmp_path / "agent_ws"
    _write_ulvo_project(proj_root, "agent_ws")
    _write_multidomain_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="agent-multidomain-demo", path=proj_root)
    defn = gw.testing_service.create_definition("demo-l4", adapter="pytest", target_pattern="tests/test_demo_l4.py")
    gw.testing_service.register_suite(proj.id, defn.id, name="demo-suite", approved=True)

    # Domain 1: software.cli_application (conforming -> accepted)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python",
            "benign_args": ["agent_demo_cli.py", "--version"],
            "help_args": ["agent_demo_cli.py", "--help"],
            "invalid_args": ["agent_demo_cli.py", "--bogus"],
        },
    )
    cli_res = run_scripted_agent_workflow(gw, "agent-multidomain")
    assert cli_res["overall_verdict"] == "accepted"
    assert cli_res["failure_count"] == 0
    assert cli_res["compact_bytes"] < cli_res["full_bytes"]

    # Domain 2A: database.relational_database (conforming -> accepted)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "agent_demo_db", "callable": "db_ok"}},
            }
        },
    )
    db_ok_res = run_scripted_agent_workflow(gw, "agent-multidomain")
    assert db_ok_res["overall_verdict"] == "accepted"
    assert db_ok_res["failure_count"] == 0
    assert db_ok_res["compact_bytes"] < db_ok_res["full_bytes"]

    # Domain 2B: database.relational_database (defective rollback -> not_accepted, targeted failure + bounded evidence)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["database"],
        categories=["database.relational_database"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"db_session": {"module": "agent_demo_db", "callable": "db_bad_rollback"}},
            }
        },
    )
    db_bad_res = run_scripted_agent_workflow(gw, "agent-multidomain")
    assert db_bad_res["overall_verdict"] == "not_accepted"
    assert db_bad_res["failure_count"] == 1
    assert db_bad_res["evidence_bytes"] > 0
    assert (db_bad_res["compact_bytes"] + db_bad_res["failures_bytes"]) < db_bad_res["full_bytes"]
