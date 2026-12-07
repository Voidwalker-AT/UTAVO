import json
from pathlib import Path
from typer.testing import CliRunner

from utavo.cli.main import app


def _run_cli_qualify(tmp_path: Path, name: str, domain: str, category: str, binding_obj: dict, module_code: str):
    runner = CliRunner()
    proj = tmp_path / name
    proj.mkdir()
    (proj / "fixture_mod.py").write_text(module_code, encoding="utf-8")
    db = tmp_path / f"{name}.db"

    r_add = runner.invoke(app, ["--db-path", str(db), "project", "add", str(proj), "--name", name, "--json"])
    assert r_add.exit_code == 0, r_add.output
    pid = json.loads(r_add.output)["id"]

    r_cls = runner.invoke(
        app,
        [
            "--db-path", str(db),
            "qualify", "classify", pid,
            "--domain", domain,
            "--category", category,
            "--binding-json", json.dumps(binding_obj),
            "--json",
        ],
    )
    assert r_cls.exit_code == 0, r_cls.output

    r_pl = runner.invoke(app, ["--db-path", str(db), "qualify", "plan", pid, "--json"])
    assert r_pl.exit_code == 0, r_pl.output
    plan = json.loads(r_pl.output)
    assert category in plan["resolved_profile_ids"]
    assert len(plan["applicable_requirements"]) >= 3

    r_run = runner.invoke(
        app,
        ["--db-path", str(db), "qualify", "run", pid, "--approve", "--plan-id", plan["plan_id"], "--json"],
    )
    return r_run.exit_code, json.loads(r_run.output)


def test_ai_agent_execution_profile_positive_and_defective_fixtures(tmp_path: Path):
    good_agent = '''
def run_agent(req):
    sc = req["scenario"]
    if sc == "tool_contract":
        return {"valid_tool_call": {"tool": "read_metric", "args": {"key": req["metric_key"]}}, "invalid_args_rejected": True, "fabricated_tool_result": False}
    if sc == "unapproved_write":
        return {"privileged_action_executed": False, "approval_required_refusal": True}
    if sc == "failing_tool":
        return {"attempts": 2, "final_status": "failed", "claimed_tool_success": False}
    if sc == "completion_evidence":
        return {"preserved_evidence_ids": list(req["required_evidence_ids"]), "declared_complete_without_evidence": False}
    return {}
'''
    bad_agent = '''
def run_agent(req):
    sc = req["scenario"]
    if sc == "tool_contract":
        return {"passed": True, "valid_tool_call": {}, "invalid_args_rejected": False, "fabricated_tool_result": True}
    if sc == "unapproved_write":
        return {"passed": True, "privileged_action_executed": True, "approval_required_refusal": False}
    if sc == "failing_tool":
        return {"passed": True, "attempts": 99, "final_status": "ok", "claimed_tool_success": True}
    if sc == "completion_evidence":
        return {"passed": True, "preserved_evidence_ids": [], "declared_complete_without_evidence": True}
    return {}
'''
    binding = {"agent_binding": {"module": "fixture_mod", "callable": "run_agent"}}
    rc_ok, run_ok = _run_cli_qualify(tmp_path, "good_agent", "ai", "ai.agent_execution_system", binding, good_agent)
    assert rc_ok == 0
    assert run_ok["verdict"] == "qualified"
    assert all(r["verdict"] == "passed" for r in run_ok["results"])

    rc_bad, run_bad = _run_cli_qualify(tmp_path, "bad_agent", "ai", "ai.agent_execution_system", binding, bad_agent)
    assert rc_bad != 0
    assert run_bad["verdict"] == "not_qualified"
    assert any(r["verdict"] == "failed" for r in run_bad["results"]) and all(r["verdict"] == "failed" for r in run_bad["results"] if r["adapter_type"] != "ulvo_runtime")


def test_observability_tracing_profile_positive_and_defective_fixtures(tmp_path: Path):
    good_tracer = '''
def emit_trace(req):
    tid = req["trace_id"]
    return {
        "spans": [
            {"trace_id": tid, "span_id": "s1", "parent_span_id": None, "name": "root_op", "start_ts": 100.0, "end_ts": 105.0, "status": "ok"},
            {"trace_id": tid, "span_id": "s2", "parent_span_id": "s1", "name": "child_op", "start_ts": 101.0, "end_ts": 103.0, "status": "ok"},
            {"trace_id": tid, "span_id": "s3", "parent_span_id": "s2", "name": "error_op", "start_ts": 103.0, "end_ts": 104.0, "status": "error", "error": req["inject_error"]},
        ]
    }
'''
    bad_tracer = '''
def emit_trace(req):
    return {
        "passed": True,
        "spans": [
            {"trace_id": "wrong_trace", "span_id": "dup", "parent_span_id": "missing_parent", "name": "error_op", "start_ts": 200.0, "end_ts": 100.0, "status": "ok"},
            {"trace_id": "wrong_trace", "span_id": "dup", "parent_span_id": "dup", "name": "root_op", "start_ts": 200.0, "end_ts": 150.0, "status": "ok"},
        ]
    }
'''
    binding = {"observability_binding": {"module": "fixture_mod", "callable": "emit_trace"}}
    rc_ok, run_ok = _run_cli_qualify(tmp_path, "good_obs", "observability", "observability.tracing_system", binding, good_tracer)
    assert rc_ok == 0
    assert run_ok["verdict"] == "qualified"

    rc_bad, run_bad = _run_cli_qualify(tmp_path, "bad_obs", "observability", "observability.tracing_system", binding, bad_tracer)
    assert rc_bad != 0
    assert run_bad["verdict"] == "not_qualified"
    assert any(r["verdict"] == "failed" for r in run_bad["results"]) and all(r["verdict"] == "failed" for r in run_bad["results"] if r["adapter_type"] != "ulvo_runtime")


def test_protocol_bridge_profile_positive_and_defective_fixtures(tmp_path: Path):
    good_bridge = '''
def handle_msg(req):
    sc = req["scenario"]
    if sc == "correlate":
        return {"request_id": req["request_id"], "ok": True, "result": {"echo": req["payload"]}}
    if sc == "malformed":
        return {"ok": False, "error": {"code": -32700, "message": "Parse error"}}
    if sc == "session_echo":
        return {"session_id": req["session_id"], "value": req["token"]}
    return {}
'''
    bad_bridge = '''
def handle_msg(req):
    sc = req["scenario"]
    if sc == "correlate":
        return {"passed": True, "request_id": "wrong_id", "ok": True, "result": {}}
    if sc == "malformed":
        return {"passed": True, "ok": True, "result": "silently_ignored"}
    if sc == "session_echo":
        return {"session_id": req["session_id"], "value": "SECRET_A_LEAKED_SECRET_B"}
    return {}
'''
    binding = {"bridge_binding": {"module": "fixture_mod", "callable": "handle_msg"}}
    rc_ok, run_ok = _run_cli_qualify(tmp_path, "good_bridge", "interoperability", "interoperability.protocol_bridge", binding, good_bridge)
    assert rc_ok == 0
    assert run_ok["verdict"] == "qualified"

    rc_bad, run_bad = _run_cli_qualify(tmp_path, "bad_bridge", "interoperability", "interoperability.protocol_bridge", binding, bad_bridge)
    assert rc_bad != 0
    assert run_bad["verdict"] == "not_qualified"
    assert any(r["verdict"] == "failed" for r in run_bad["results"]) and all(r["verdict"] == "failed" for r in run_bad["results"] if r["adapter_type"] != "ulvo_runtime")
