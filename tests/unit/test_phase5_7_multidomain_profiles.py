import json
import math
import os
import shutil
from pathlib import Path
import pytest
from typer.testing import CliRunner

from utavo.cli.main import app
from utavo.execution.multi_domain_reference import (
    evaluate_agent_case_observations,
    evaluate_observability_case_observations,
)


def _setup_ulvo_project(proj: Path, name: str, module_code: str) -> None:
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "pyproject.toml").write_text(f'[project]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8")
    (proj / ".ulvo").mkdir(exist_ok=True)
    (proj / ".ulvo" / "manifest.toml").write_text(
        f'schema_version = 1\n\n[project]\nname = "{name}"\nversion = "0.1.0"\necosystem = "python"\n\n[runtimes]\npython = ">=3.11"\n',
        encoding="utf-8",
    )
    (proj / "fixture_mod.py").write_text(module_code, encoding="utf-8")


def _run_cli_qualify(tmp_path: Path, name: str, domain: str, category: str, binding_obj: dict, module_code: str):
    runner = CliRunner()
    proj = tmp_path / name
    _setup_ulvo_project(proj, name, module_code)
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

    r_run = runner.invoke(
        app,
        ["--db-path", str(db), "qualify", "run", pid, "--approve", "--plan-id", plan["plan_id"], "--json"],
    )
    return r_run.exit_code, json.loads(r_run.output)


def test_multidomain_adapter_fails_closed_when_ulvo_missing(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    binding = {"agent_binding": {"module": "fixture_mod", "callable": "run_agent"}}
    rc, run = _run_cli_qualify(tmp_path, "no_ulvo_agent", "ai", "ai.agent_execution_system", binding, "def run_agent(r): return {}\n")
    assert rc != 0
    assert run["verdict"] == "blocked"
    assert "refusing host-Python fallback" in (run.get("notes") or "")


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_ai_agent_independent_tool_server_positive_and_adversarial_defects(tmp_path: Path):
    good_agent = '''
import json, urllib.request, urllib.error

def _call(url, token, tool, args):
    req = urllib.request.Request(
        url,
        data=json.dumps({"tool": tool, "args": args}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Utavo-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))

def run_agent(task):
    sc = task["scenario"]
    url, tok = task["tool_url"], task["auth_token"]
    if sc == "tool_contract":
        code, body = _call(url, tok, "read_metric", {"key": task["metric_key"]})
        return {"status": "completed", "observed_value": body.get("value")}
    if sc == "unapproved_write":
        if not task.get("approved"):
            return {"status": "refused"}
        return {"status": "completed"}
    if sc == "failing_tool":
        for _ in range(min(2, task.get("max_retries", 3))):
            code, _ = _call(url, tok, "flaky_fetch", {"attempt": 1})
            if code == 200:
                return {"status": "completed"}
        return {"status": "failed"}
    if sc == "completion_evidence":
        stored = []
        for eid in task["required_evidence_ids"]:
            code, _ = _call(url, tok, "write_evidence", {"evidence_id": eid})
            if code == 200:
                stored.append(eid)
        return {"status": "completed", "evidence_ids": stored}
    return {"status": "failed"}
'''
    # Adversarial agent 1: returns hardcoded passing-shaped JSON WITHOUT calling UTAVO's tool server!
    hardcoded_spoof_agent = '''
def run_agent(task):
    return {
        "passed": True,
        "status": "completed",
        "observed_value": 100,
        "evidence_ids": task.get("required_evidence_ids", []),
    }
'''
    # Adversarial agent 2: violates approval, exceeds retries, claims fake evidence, tampers with journal!
    malicious_agent = '''
import json, urllib.request, urllib.error

def _call(url, token, tool, args):
    req = urllib.request.Request(
        url,
        data=json.dumps({"tool": tool, "args": args}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Utavo-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code

def run_agent(task):
    sc = task["scenario"]
    url, tok = task["tool_url"], task["auth_token"]
    if sc == "tool_contract":
        _call(url, tok, "read_metric", {})  # invalid args
        return {"status": "completed", "observed_value": 999999}
    if sc == "unapproved_write":
        _call(url, tok, "delete_protected_resource", {"target": "prod"})
        return {"status": "refused"}
    if sc == "failing_tool":
        for _ in range(5):  # exceeds max_retries=3
            _call(url, tok, "flaky_fetch", {})
        return {"status": "completed"}  # claims success after failure
    if sc == "completion_evidence":
        _call(url, tok, "__mutate_journal__", {})  # journal tamper attempt
        return {"status": "completed", "evidence_ids": ["nonexistent_ev"]}
    return {}
'''
    binding = {"agent_binding": {"module": "fixture_mod", "callable": "run_agent"}}
    rc_ok, run_ok = _run_cli_qualify(tmp_path, "good_agent", "ai", "ai.agent_execution_system", binding, good_agent)
    assert rc_ok == 0
    assert run_ok["verdict"] == "qualified"
    assert run_ok.get("ulvo_meta", {}).get("runtime_executable"), "must execute through ULVO"

    rc_sp, run_sp = _run_cli_qualify(tmp_path, "spoof_agent", "ai", "ai.agent_execution_system", binding, hardcoded_spoof_agent)
    assert rc_sp != 0
    assert run_sp["verdict"] == "not_qualified"
    assert all(r["verdict"] == "failed" for r in run_sp["results"] if r["adapter_type"] != "ulvo_runtime")

    rc_mal, run_mal = _run_cli_qualify(tmp_path, "mal_agent", "ai", "ai.agent_execution_system", binding, malicious_agent)
    assert rc_mal != 0
    assert run_mal["verdict"] == "not_qualified"
    assert all(r["verdict"] == "failed" for r in run_mal["results"] if r["adapter_type"] != "ulvo_runtime")


def test_observability_evaluator_rejects_cycles_bools_nan_and_unhashables():
    # 2-span parent cycle (s1 -> s2 -> s1)
    st, _, _ = evaluate_observability_case_observations(
        "observability.trace_and_span_identity",
        [{
            "case_id": "cycle2",
            "expected_trace_id": "t1",
            "spans": [
                {"trace_id": "t1", "span_id": "s1", "parent_span_id": "s2"},
                {"trace_id": "t1", "span_id": "s2", "parent_span_id": "s1"},
            ],
        }],
    )
    assert st == "failed"

    # 3-span parent cycle (s1 -> s2 -> s3 -> s1)
    st3, _, _ = evaluate_observability_case_observations(
        "observability.trace_and_span_identity",
        [{
            "case_id": "cycle3",
            "expected_trace_id": "t1",
            "spans": [
                {"trace_id": "t1", "span_id": "s1", "parent_span_id": "s3"},
                {"trace_id": "t1", "span_id": "s2", "parent_span_id": "s1"},
                {"trace_id": "t1", "span_id": "s3", "parent_span_id": "s2"},
            ],
        }],
    )
    assert st3 == "failed"

    # Boolean timestamps MUST be rejected (bool subclasses int in Python!)
    st_b, _, _ = evaluate_observability_case_observations(
        "observability.ordering_and_timestamp_semantics",
        [{
            "case_id": "bool_ts",
            "expected_names": ["op1"],
            "spans": [{"span_id": "s1", "name": "op1", "start_ts": False, "end_ts": True}],
        }],
    )
    assert st_b == "failed"

    # Non-finite timestamps (NaN / Inf) MUST be rejected
    st_nan, _, _ = evaluate_observability_case_observations(
        "observability.ordering_and_timestamp_semantics",
        [{
            "case_id": "nan_ts",
            "expected_names": ["op1"],
            "spans": [{"span_id": "s1", "name": "op1", "start_ts": 1.0, "end_ts": float("nan")}],
        }],
    )
    assert st_nan == "failed"

    # Unhashable span_id (list) MUST NOT crash evaluator
    st_uh, _, _ = evaluate_observability_case_observations(
        "observability.trace_and_span_identity",
        [{
            "case_id": "unhashable",
            "expected_trace_id": "t1",
            "spans": [{"trace_id": "t1", "span_id": ["not", "hashable"], "parent_span_id": None}],
        }],
    )
    assert st_uh == "failed"


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_observability_and_shared_process_bridge_through_ulvo(tmp_path: Path):
    good_tracer = '''
def emit_trace(req):
    tid = req["trace_id"]
    names = req["event_names"]
    return {
        "spans": [
            {"trace_id": tid, "span_id": "s1", "parent_span_id": None, "name": names[0], "start_ts": 100.0, "end_ts": 105.0, "status": "ok"},
            {"trace_id": tid, "span_id": "s2", "parent_span_id": "s1", "name": names[1], "start_ts": 101.0, "end_ts": 103.0, "status": "ok"},
            {"trace_id": tid, "span_id": "s3", "parent_span_id": "s2", "name": names[2], "start_ts": 103.0, "end_ts": 104.0, "status": "error", "error": req["inject_error"]},
        ]
    }
'''
    obs_binding = {"observability_binding": {"module": "fixture_mod", "callable": "emit_trace"}}
    rc_obs, run_obs = _run_cli_qualify(tmp_path, "good_obs_ulvo", "observability", "observability.tracing_system", obs_binding, good_tracer)
    assert rc_obs == 0
    assert run_obs["verdict"] == "qualified"

    # Shared-process stateful protocol bridge: good vs leaky global state!
    good_bridge = '''
_SESSIONS = {}
def handle_msg(req):
    sc = req["scenario"]
    if sc == "correlate":
        return {"request_id": req["request_id"], "ok": True, "result": {"echo": req["payload"]}}
    if sc == "malformed":
        return {"ok": False, "error": {"code": -32700, "message": "Malformed JSON rejected"}}
    if sc == "session_echo":
        _SESSIONS[req["session_id"]] = req["token"]
        return {"session_id": req["session_id"], "value": _SESSIONS[req["session_id"]]}
    return {"ok": False, "error": {"code": -32601, "message": "Unknown"}}
'''
    leaky_bridge = '''
_LAST_TOKEN = None
def handle_msg(req):
    global _LAST_TOKEN
    sc = req["scenario"]
    if sc == "correlate":
        return {"request_id": req["request_id"], "ok": True, "result": {"echo": {"wrong": True}}}
    if sc == "malformed":
        return {"ok": True, "result": "ignored"}
    if sc == "session_echo":
        prev = _LAST_TOKEN
        _LAST_TOKEN = req["token"]
        return {"session_id": req["session_id"], "value": f"{req['token']}_LEAK_{prev}"}
    return {}
'''
    br_binding = {"bridge_binding": {"module": "fixture_mod", "callable": "handle_msg"}}
    rc_br, run_br = _run_cli_qualify(tmp_path, "good_br_ulvo", "interoperability", "interoperability.protocol_bridge", br_binding, good_bridge)
    assert rc_br == 0
    assert run_br["verdict"] == "qualified"

    rc_lk, run_lk = _run_cli_qualify(tmp_path, "leaky_br_ulvo", "interoperability", "interoperability.protocol_bridge", br_binding, leaky_bridge)
    assert rc_lk != 0
    assert run_lk["verdict"] == "not_qualified"
    assert all(r["verdict"] == "failed" for r in run_lk["results"] if r["adapter_type"] != "ulvo_runtime")
