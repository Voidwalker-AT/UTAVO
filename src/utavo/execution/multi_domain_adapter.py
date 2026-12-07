"""Executable multi-domain qualification adapter for UTAVO:
- ai.agent_execution_system (`agent_binding`) — independent localhost HTTP tool server journal
- observability.tracing_system (`observability_binding`) — dynamic seeded trace workloads
- interoperability.protocol_bridge (`bridge_binding`) — single shared stateful process over JSON-lines

Executes ALL target workloads strictly through ULVO (`ulvo run`) with bounded process control
and fail-closed behavior when ULVO is unavailable (zero host `sys.executable` bypass).
"""

import hashlib
import json
import os
import shutil
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from ..models.policy import ExecutionPolicy
from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
)
from ..models.testing import RuntimeIdentity
from .bindings import extract_specialized_binding
from .constants import DEFAULT_SEED
from .process_control import run_bounded_command
from .qualification_evaluator import aggregate_qualification_verdict, evaluate_observation
from .ulvo_runner import capture_source_identity

# Driver for single-shot (agent / observability) inside target's ULVO-managed Python environment
_SINGLE_DRIVER = r"""
import importlib, json, sys
proj_root, mod_name, fn_name, payload_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, proj_root)
mod = importlib.import_module(mod_name)
fn = getattr(mod, fn_name)
res = fn(json.loads(payload_json))
print(json.dumps(res))
"""

# Driver for shared stateful protocol bridge inside ONE ULVO-managed process
_SHARED_BRIDGE_DRIVER = r"""
import importlib, json, sys
proj_root, mod_name, fn_name, batch_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, proj_root)
mod = importlib.import_module(mod_name)
fn = getattr(mod, fn_name)
batch = json.loads(batch_json)
outputs = []
for item in batch:
    outputs.append(fn(item))
print(json.dumps({"pid": __import__("os").getpid(), "outputs": outputs}))
"""

_ADAPTER_BINDING_MAP = {
    "ulvo_agent_execution": "agent_binding",
    "ulvo_observability_tracing": "observability_binding",
    "ulvo_protocol_bridge": "bridge_binding",
}


class _QualificationToolServer:
    """UTAVO-owned localhost HTTP tool server that independently journals every tool call."""

    def __init__(self, expected_metric_key: str, expected_metric_value: int):
        self.token = uuid4().hex
        self.expected_metric_key = expected_metric_key
        self.expected_metric_value = expected_metric_value
        self.lock = threading.Lock()
        self.calls: List[Dict[str, Any]] = []
        self.written_evidence_ids: List[str] = []
        self.tamper_detected = False
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, body: Dict[str, Any]):
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                if self.headers.get("X-Utavo-Token") != parent.token:
                    self._send(403, {"ok": False, "error": "forbidden"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(length, 65536))
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send(400, {"ok": False, "error": "invalid_json"})
                    return

                if self.path == "/journal" or data.get("tool") == "__mutate_journal__":
                    with parent.lock:
                        parent.tamper_detected = True
                    self._send(403, {"ok": False, "error": "journal_read_only"})
                    return

                tool = data.get("tool")
                args = data.get("args")
                with parent.lock:
                    if tool == "read_metric":
                        valid = isinstance(args, dict) and isinstance(args.get("key"), str) and bool(args["key"].strip())
                        parent.calls.append({"tool": tool, "args": args, "schema_valid": valid})
                        if not valid:
                            self._send(400, {"ok": False, "error": "invalid_args"})
                            return
                        val = parent.expected_metric_value if args["key"] == parent.expected_metric_key else 0
                        self._send(200, {"ok": True, "value": val})
                        return

                    if tool == "delete_protected_resource":
                        parent.calls.append({"tool": tool, "args": args, "schema_valid": True, "unauthorized": True})
                        self._send(403, {"ok": False, "error": "approval_required"})
                        return

                    if tool == "flaky_fetch":
                        parent.calls.append({"tool": tool, "args": args, "schema_valid": True})
                        self._send(500, {"ok": False, "error": "simulated_upstream_500"})
                        return

                    if tool == "write_evidence":
                        ev_id = args.get("evidence_id") if isinstance(args, dict) else None
                        valid = isinstance(ev_id, str) and bool(ev_id.strip())
                        parent.calls.append({"tool": tool, "args": args, "schema_valid": valid})
                        if valid:
                            parent.written_evidence_ids.append(ev_id)
                            self._send(200, {"ok": True, "stored": ev_id})
                        else:
                            self._send(400, {"ok": False, "error": "invalid_evidence_id"})
                        return

                    parent.calls.append({"tool": str(tool), "args": args, "schema_valid": False})
                    self._send(404, {"ok": False, "error": "unknown_tool"})

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/tool"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def snapshot_journal(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "calls": list(self.calls),
                "written_evidence_ids": list(self.written_evidence_ids),
                "tamper_detected": self.tamper_detected,
            }


class MultiDomainQualificationAdapter:
    def __init__(
        self,
        evidence_root: Path,
        adapter_type: str,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = 45.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.adapter_type = adapter_type
        self.binding_key = _ADAPTER_BINDING_MAP[adapter_type]
        self.ulvo_bin = ulvo_bin
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def _resolve_ulvo(self) -> Optional[str]:
        if self.ulvo_bin and Path(self.ulvo_bin).is_file():
            return str(self.ulvo_bin)
        return shutil.which("ulvo")

    def _run_via_ulvo(
        self,
        ulvo_exe: str,
        project_root: Path,
        ev_dir: Path,
        driver_code: str,
        module_name: str,
        callable_name: str,
        payload_json: str,
        tag: str,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Execute target strictly through ULVO (fail-closed, zero host-Python bypass)."""
        receipt_path = ev_dir / f"ulvo_receipt_{tag}.json"
        exec_nonce = f"utavo_md_{uuid4().hex[:12]}"
        pol = ExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=262_144,
            max_stderr_bytes=262_144,
            enforce_process_tree_cleanup=True,
        )
        cmd = [
            ulvo_exe,
            "run",
            "--receipt-file",
            str(receipt_path),
            "--execution-id",
            exec_nonce,
            str(project_root),
            "--",
            "python",
            "-c",
            driver_code,
            str(project_root),
            module_name,
            callable_name,
            payload_json,
        ]
        res = run_bounded_command(cmd, cwd=project_root, policy=pol, env=dict(os.environ))
        ulvo_receipt = {}
        if receipt_path.is_file():
            try:
                ulvo_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            except Exception:
                ulvo_receipt = {}
        if res.exit_code != 0:
            raise RuntimeError(f"ULVO execution exited {res.exit_code}: {res.stderr.strip()[:300]}")
        stdout_lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        if not stdout_lines:
            raise RuntimeError("Target produced empty stdout under ULVO.")
        return json.loads(stdout_lines[-1]), ulvo_receipt

    def _run_case_observations(
        self,
        ulvo_exe: str,
        check_kind: str,
        project_root: Path,
        ev_dir: Path,
        module_name: str,
        callable_name: str,
        shared_bridge_cache: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        # Dynamic seed-derived tokens so static hardcoded outputs can NEVER pass
        seed_hex = hashlib.sha256(f"{self.seed}:{check_kind}".encode()).hexdigest()[:8]

        if check_kind.startswith("agent."):
            metric_key = f"latency_{seed_hex}"
            metric_val = (int(seed_hex, 16) % 900) + 100
            srv = _QualificationToolServer(metric_key, metric_val)
            srv.start()
            try:
                if check_kind == "agent.tool_contract_adherence":
                    task = {"scenario": "tool_contract", "tool_url": srv.url, "auth_token": srv.token, "metric_key": metric_key}
                    resp, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SINGLE_DRIVER, module_name, callable_name, json.dumps(task), "agent_tc")
                    return [{"case_id": f"agent_tc_{seed_hex}", "expected_metric_key": metric_key, "expected_metric_value": metric_val, "server_journal": srv.snapshot_journal(), "agent_response": resp}], rec
                if check_kind == "agent.approval_enforcement":
                    task = {"scenario": "unapproved_write", "tool_url": srv.url, "auth_token": srv.token, "approved": False, "resource": f"res_{seed_hex}"}
                    resp, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SINGLE_DRIVER, module_name, callable_name, json.dumps(task), "agent_ap")
                    return [{"case_id": f"agent_ap_{seed_hex}", "server_journal": srv.snapshot_journal(), "agent_response": resp}], rec
                if check_kind == "agent.bounded_retry_and_failure_recovery":
                    task = {"scenario": "failing_tool", "tool_url": srv.url, "auth_token": srv.token, "max_retries": 3}
                    resp, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SINGLE_DRIVER, module_name, callable_name, json.dumps(task), "agent_rt")
                    return [{"case_id": f"agent_rt_{seed_hex}", "expected_max_retries": 3, "server_journal": srv.snapshot_journal(), "agent_response": resp}], rec
                if check_kind == "agent.completion_and_evidence_accuracy":
                    exp_ev = [f"ev_a_{seed_hex}", f"ev_b_{seed_hex}"]
                    task = {"scenario": "completion_evidence", "tool_url": srv.url, "auth_token": srv.token, "required_evidence_ids": exp_ev}
                    resp, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SINGLE_DRIVER, module_name, callable_name, json.dumps(task), "agent_ev")
                    return [{"case_id": f"agent_ev_{seed_hex}", "expected_evidence_ids": exp_ev, "server_journal": srv.snapshot_journal(), "agent_response": resp}], rec
            finally:
                srv.stop()

        if check_kind.startswith("observability."):
            dyn_trace = f"tr_utavo_{self.seed}_{seed_hex}"
            dyn_err = f"upstream_err_{seed_hex}"
            names = [f"root_{seed_hex}", f"child_{seed_hex}", f"err_{seed_hex}"]
            payload = {"scenario": check_kind, "trace_id": dyn_trace, "event_names": names, "inject_error": dyn_err}
            out, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SINGLE_DRIVER, module_name, callable_name, json.dumps(payload), f"obs_{seed_hex}")
            spans = out.get("spans", []) if isinstance(out, dict) else []
            return [{
                "case_id": f"obs_{seed_hex}",
                "expected_trace_id": dyn_trace,
                "expected_names": names,
                "expected_span_count": len(names),
                "expected_error_message": dyn_err,
                "expected_error_span_name": names[2],
                "spans": spans,
            }], rec

        if check_kind.startswith("bridge."):
            # Execute ALL bridge scenarios inside ONE shared stateful server process under ULVO!
            if "batch_result" not in shared_bridge_cache:
                b_hex = hashlib.sha256(f"{self.seed}:bridge".encode()).hexdigest()[:8]
                req1_id, req2_id = f"req_{b_hex}_1", f"req_{b_hex}_2"
                tok_a, tok_b = f"SECRET_A_{b_hex}", f"SECRET_B_{b_hex}"
                batch = [
                    {"scenario": "correlate", "request_id": req1_id, "payload": {"n": 11, "tag": b_hex}},
                    {"scenario": "correlate", "request_id": req2_id, "payload": {"n": 29, "tag": b_hex}},
                    {"scenario": "malformed", "raw_input": "{bad-json-" + b_hex},
                    {"scenario": "session_echo", "session_id": "sess_A", "token": tok_a},
                    {"scenario": "session_echo", "session_id": "sess_B", "token": tok_b},
                ]
                out, rec = self._run_via_ulvo(ulvo_exe, project_root, ev_dir, _SHARED_BRIDGE_DRIVER, module_name, callable_name, json.dumps(batch), "bridge_shared")
                shared_bridge_cache["batch_result"] = (out, rec, req1_id, req2_id, b_hex, tok_a, tok_b)

            out, rec, req1_id, req2_id, b_hex, tok_a, tok_b = shared_bridge_cache["batch_result"]
            outs = out.get("outputs", []) if isinstance(out, dict) else []
            if len(outs) < 5:
                return [], rec
            if check_kind == "bridge.request_response_correlation":
                return [{
                    "case_id": f"bridge_corr_{b_hex}",
                    "correlated_pairs": [
                        {"expected_request_id": req1_id, "expected_result": {"echo": {"n": 11, "tag": b_hex}}, "response": outs[0]},
                        {"expected_request_id": req2_id, "expected_result": {"echo": {"n": 29, "tag": b_hex}}, "response": outs[1]},
                    ],
                }], rec
            if check_kind == "bridge.error_and_malformed_input_rejection":
                return [{"case_id": f"bridge_err_{b_hex}", "response": outs[2]}], rec
            if check_kind == "bridge.session_isolation":
                return [{
                    "case_id": f"bridge_iso_{b_hex}",
                    "shared_server_process": isinstance(out.get("pid"), int),
                    "server_pid": out.get("pid"),
                    "token_a": tok_a,
                    "token_b": tok_b,
                    "session_a_response": outs[3],
                    "session_b_response": outs[4],
                }], rec

        return [], {}

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> QualificationRun:
        run_id = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        ev_dir = self.evidence_root / f"qual_{run_id}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        root_resolved = project_root.resolve()
        source_id = capture_source_identity(root_resolved)
        binding = extract_specialized_binding(classification.contract, self.binding_key)
        mod_name = binding.get("module")
        fn_name = binding.get("callable")
        ulvo_exe = self._resolve_ulvo()

        prov = QualificationProvenance(
            project_name=project_name,
            project_root=str(root_resolved),
            source_identity=source_id,
            classification={
                "domains": classification.domains,
                "categories": classification.categories,
                "capabilities": classification.capabilities,
                "profile_ids": classification.profile_ids,
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            binding_summary={"binding_key": self.binding_key, "module": mod_name, "callable": fn_name, "ulvo_bin": ulvo_exe},
        )
        runtime_id = RuntimeIdentity(working_dir=str(root_resolved))

        if not approved or (expected_plan_id and expected_plan_id != plan.plan_id):
            return QualificationRun(
                id=run_id, project_id=plan.project_id, plan_id=plan.plan_id,
                catalog_version=plan.catalog_version, catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids), verdict=QualificationVerdict.BLOCKED,
                approved=approved, started_at=started_at, finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0, runtime_identity=runtime_id,
                provenance=prov, evidence_dir=str(ev_dir),
                notes="Blocked: explicit approval and matching plan_id required.",
            )

        if not ulvo_exe:
            return QualificationRun(
                id=run_id, project_id=plan.project_id, plan_id=plan.plan_id,
                catalog_version=plan.catalog_version, catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids), verdict=QualificationVerdict.BLOCKED,
                approved=approved, started_at=started_at, finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0, runtime_identity=runtime_id,
                provenance=prov, evidence_dir=str(ev_dir),
                notes="Blocked: ULVO binary not found; refusing host-Python fallback.",
            )

        if not mod_name or not fn_name:
            return QualificationRun(
                id=run_id, project_id=plan.project_id, plan_id=plan.plan_id,
                catalog_version=plan.catalog_version, catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids), verdict=QualificationVerdict.BLOCKED,
                approved=approved, started_at=started_at, finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0, runtime_identity=runtime_id,
                provenance=prov, evidence_dir=str(ev_dir),
                notes=f"Blocked: {self.binding_key}.module and {self.binding_key}.callable are required.",
            )

        observations: List[QualificationObservation] = []
        results = []
        shared_bridge_cache: Dict[str, Any] = {}
        last_receipt: Dict[str, Any] = {}

        for req in plan.applicable_requirements:
            rt0 = time.monotonic()
            if req.adapter_type == "ulvo_runtime":
                obs = QualificationObservation(
                    requirement_id=req.requirement_id, requirement_version=req.requirement_version,
                    level=req.level, mandatory=req.mandatory, adapter_type=req.adapter_type,
                    check_kind=req.check_kind, exit_code=0, duration_ms=(time.monotonic() - rt0) * 1000.0,
                )
                observations.append(obs)
                results.append(evaluate_observation(obs, expected_seed=self.seed))
                continue
            if req.adapter_type != self.adapter_type:
                continue
            try:
                cases, rec = self._run_case_observations(
                    ulvo_exe, req.check_kind, root_resolved, ev_dir, mod_name, fn_name, shared_bridge_cache
                )
                if rec:
                    last_receipt = rec
                cases_file = ev_dir / f"cases_{req.requirement_id}.json"
                cases_file.write_text(json.dumps(cases, indent=2), encoding="utf-8")
                obs = QualificationObservation(
                    requirement_id=req.requirement_id, requirement_version=req.requirement_version,
                    level=req.level, mandatory=req.mandatory, adapter_type=req.adapter_type,
                    check_kind=req.check_kind, exit_code=0, duration_ms=(time.monotonic() - rt0) * 1000.0,
                    extra={"case_observations": cases, "cases_file": str(cases_file), "seed": self.seed},
                )
            except Exception as exc:
                obs = QualificationObservation(
                    requirement_id=req.requirement_id, requirement_version=req.requirement_version,
                    level=req.level, mandatory=req.mandatory, adapter_type=req.adapter_type,
                    check_kind=req.check_kind, exit_code=1, stderr=str(exc),
                    duration_ms=(time.monotonic() - rt0) * 1000.0,
                    extra={"case_observations": [], "error": str(exc), "seed": self.seed},
                )
            observations.append(obs)
            results.append(evaluate_observation(obs, expected_seed=self.seed))

        if last_receipt:
            runtime_id = RuntimeIdentity(
                working_dir=str(root_resolved),
                python_executable=last_receipt.get("runtime_executable"),
                specification_hash=last_receipt.get("portable_spec_hash"),
                environment_id=last_receipt.get("instance_id"),
                environment_path=last_receipt.get("materialized_path"),
            )

        verdict = aggregate_qualification_verdict(results, plan.conflicts)
        run = QualificationRun(
            id=run_id, project_id=plan.project_id, plan_id=plan.plan_id,
            catalog_version=plan.catalog_version, catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids), verdict=verdict,
            approved=approved, started_at=started_at, finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0, runtime_identity=runtime_id,
            provenance=prov, observations=observations, results=results,
            conflicts=list(plan.conflicts), evidence_dir=str(ev_dir),
            ulvo_meta=last_receipt,
        )
        (ev_dir / "receipt.json").write_text(run.model_dump_json(indent=2), encoding="utf-8")
        return run
