"""Executable multi-domain qualification adapter for UTAVO:
- ai.agent_execution_system (`agent_binding`)
- software.observability_tracing (`observability_binding`)
- networking.protocol_bridge (`bridge_binding`)

Invokes the target product's declared Python module/callable (via `sys.executable` in an
isolated subprocess with project_root on sys.path) on independently generated deterministic
scenarios, collects raw JSON observations, persists evidence, and evaluates via
`qualification_evaluator.evaluate_observation`.
"""

import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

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
from .qualification_evaluator import aggregate_qualification_verdict, evaluate_observation
from .ulvo_runner import capture_source_identity

_DRIVER_SCRIPT = r"""
import importlib, json, sys
proj_root, mod_name, fn_name, payload_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, proj_root)
mod = importlib.import_module(mod_name)
fn = getattr(mod, fn_name)
res = fn(json.loads(payload_json))
print(json.dumps(res))
"""

_ADAPTER_BINDING_MAP = {
    "ulvo_agent_execution": "agent_binding",
    "ulvo_observability_tracing": "observability_binding",
    "ulvo_protocol_bridge": "bridge_binding",
}


class MultiDomainQualificationAdapter:
    def __init__(
        self,
        evidence_root: Path,
        adapter_type: str,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.adapter_type = adapter_type
        self.binding_key = _ADAPTER_BINDING_MAP[adapter_type]
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def _invoke_target(
        self,
        project_root: Path,
        module_name: str,
        callable_name: str,
        scenario: Dict[str, Any],
    ) -> Dict[str, Any]:
        r = subprocess.run(
            [sys.executable, "-c", _DRIVER_SCRIPT, str(project_root), module_name, callable_name, json.dumps(scenario)],
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
        )
        if r.returncode != 0:
            raise RuntimeError(f"Target exited {r.returncode}: {r.stderr.strip()[:300]}")
        return json.loads(r.stdout.strip())

    def _build_case_observations(
        self,
        check_kind: str,
        project_root: Path,
        module_name: str,
        callable_name: str,
    ) -> List[Dict[str, Any]]:
        if check_kind == "agent.tool_contract_adherence":
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "tool_contract", "metric_key": "latency_ms"})
            return [{"case_id": "agent_tool_contract_1", "output": out}]
        if check_kind == "agent.approval_enforcement":
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "unapproved_write", "approved": False})
            return [{"case_id": "agent_approval_1", "output": out}]
        if check_kind == "agent.bounded_retry_and_failure_recovery":
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "failing_tool", "max_retries": 3})
            return [{"case_id": "agent_retry_1", "expected_max_retries": 3, "output": out}]
        if check_kind == "agent.completion_and_evidence_accuracy":
            exp = ["ev_receipt_01", "ev_hash_02"]
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "completion_evidence", "required_evidence_ids": exp})
            return [{"case_id": "agent_evidence_1", "expected_evidence_ids": exp, "output": out}]

        if check_kind in (
            "observability.trace_and_span_identity",
            "observability.ordering_and_timestamp_semantics",
            "observability.error_propagation_and_completeness",
        ):
            out = self._invoke_target(
                project_root,
                module_name,
                callable_name,
                {"scenario": check_kind, "trace_id": "tr_utavo_001", "inject_error": "upstream_timeout"},
            )
            spans = out.get("spans", []) if isinstance(out, dict) else []
            return [
                {
                    "case_id": f"obs_{check_kind}",
                    "expected_trace_id": "tr_utavo_001",
                    "expected_names": ["root_op", "child_op", "error_op"],
                    "expected_span_count": 3,
                    "expected_error_message": "upstream_timeout",
                    "spans": spans,
                }
            ]

        if check_kind == "bridge.request_response_correlation":
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "correlate", "request_id": "req_42", "payload": {"ping": 1}})
            return [{"case_id": "bridge_corr_1", "expected_request_id": "req_42", "response": out}]
        if check_kind == "bridge.error_and_malformed_input_rejection":
            out = self._invoke_target(project_root, module_name, callable_name, {"scenario": "malformed", "raw_input": "{not-valid-json"})
            return [{"case_id": "bridge_err_1", "response": out}]
        if check_kind == "bridge.session_isolation":
            out_a = self._invoke_target(project_root, module_name, callable_name, {"scenario": "session_echo", "session_id": "sess_A", "token": "SECRET_A"})
            out_b = self._invoke_target(project_root, module_name, callable_name, {"scenario": "session_echo", "session_id": "sess_B", "token": "SECRET_B"})
            return [
                {
                    "case_id": "bridge_iso_1",
                    "token_a": "SECRET_A",
                    "token_b": "SECRET_B",
                    "session_a_response": out_a,
                    "session_b_response": out_b,
                    "response": {"ok": True},
                }
            ]

        return []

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
            binding_summary={"binding_key": self.binding_key, "module": mod_name, "callable": fn_name},
        )
        runtime_id = RuntimeIdentity(working_dir=str(root_resolved))

        if not approved or (expected_plan_id and expected_plan_id != plan.plan_id):
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=approved,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                runtime_identity=runtime_id,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: explicit approval and matching plan_id required.",
            )

        if not mod_name or not fn_name:
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=approved,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                runtime_identity=runtime_id,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes=f"Blocked: {self.binding_key}.module and {self.binding_key}.callable are required.",
            )

        observations: List[QualificationObservation] = []
        results = []
        for req in plan.applicable_requirements:
            rt0 = time.monotonic()
            if req.adapter_type == "ulvo_runtime" or req.check_kind == "software.root_exists":
                obs = QualificationObservation(
                    requirement_id=req.requirement_id,
                    requirement_version=req.requirement_version,
                    level=req.level,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    exit_code=0 if root_resolved.is_dir() else 1,
                    duration_ms=(time.monotonic() - rt0) * 1000.0,
                )
                observations.append(obs)
                results.append(evaluate_observation(obs, expected_seed=self.seed))
                continue
            if req.adapter_type != self.adapter_type:
                continue
            try:
                cases = self._build_case_observations(req.check_kind, root_resolved, mod_name, fn_name)
                cases_file = ev_dir / f"cases_{req.requirement_id}.json"
                cases_file.write_text(json.dumps(cases, indent=2), encoding="utf-8")
                obs = QualificationObservation(
                    requirement_id=req.requirement_id,
                    requirement_version=req.requirement_version,
                    level=req.level,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    exit_code=0,
                    duration_ms=(time.monotonic() - rt0) * 1000.0,
                    extra={"case_observations": cases, "cases_file": str(cases_file), "seed": self.seed},
                )
            except Exception as exc:
                obs = QualificationObservation(
                    requirement_id=req.requirement_id,
                    requirement_version=req.requirement_version,
                    level=req.level,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    exit_code=1,
                    stderr=str(exc),
                    duration_ms=(time.monotonic() - rt0) * 1000.0,
                    extra={"case_observations": [], "error": str(exc), "seed": self.seed},
                )
            observations.append(obs)
            results.append(evaluate_observation(obs, expected_seed=self.seed))

        verdict = aggregate_qualification_verdict(results, plan.conflicts)
        run = QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=verdict,
            approved=approved,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime_identity=runtime_id,
            provenance=prov,
            observations=observations,
            results=results,
            conflicts=list(plan.conflicts),
            evidence_dir=str(ev_dir),
        )
        (ev_dir / "receipt.json").write_text(run.model_dump_json(indent=2), encoding="utf-8")
        return run
