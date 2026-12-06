"""ULVO-backed structured numerical qualification adapter for deep learning tensor libraries.

Key invariants:
- Reuses `ulvo_runner` (shell=False, sanitized ULVO env, bounded timeout with Windows
  process-tree termination, raw stdout/stderr/ulvo_meta capture, mixed-stdout envelope split).
- Enforces strict approval binding: requires BOTH `approved=True` AND `expected_plan_id == plan.plan_id`.
- Sends centrally generated protocol v1.0 JSON requests over stdin and collects raw target
  observations without trusting any target-reported `passed`/`expected_output`/`tolerance` fields.
- Delegates all numerical evaluation and verdict aggregation to `qualification_evaluator`.
"""

import json
import re
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    RequirementResult,
)
from ..models.testing import RuntimeIdentity
from .bindings import load_python_callable_bridge, validate_binding_contract
from .dl_gradient_reference import generate_gradient_reference_cases
from .dl_numerical_reference import DEFAULT_SEED, PROTOCOL_VERSION, generate_reference_cases
from .dl_training_reference import generate_training_reference_cases
from .qualification_evaluator import aggregate_qualification_verdict, evaluate_observation
from .ulvo_runner import (
    DEFAULT_TIMEOUT_SECONDS,
    build_sanitized_ulvo_env,
    capture_source_identity,
    resolve_ulvo_runtime,
    run_ulvo_command,
    validate_arg_vector,
    validate_entrypoint,
)


class UlvoStructuredNumericalAdapter:
    """Executes centrally generated numerical reference cases inside a target's ULVO environment."""

    adapter_name = "ulvo_dl_numerical"

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin or shutil.which("ulvo")
        self.timeout_seconds = timeout_seconds
        self.seed = seed
        self._ulvo_env = build_sanitized_ulvo_env(self.ulvo_bin)

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
        run_id: Optional[UUID] = None,
    ) -> QualificationRun:
        run_uuid = run_id or uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        resolved_root = project_root.resolve()
        evidence_dir = self.evidence_root / "qualification" / str(run_uuid)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        authoritative_seed = plan.seed
        provenance = QualificationProvenance(
            project_name=project_name,
            project_root=str(resolved_root),
            source_identity=capture_source_identity(resolved_root),
            classification={
                "domains": list(classification.domains),
                "categories": list(classification.categories),
                "capabilities": list(classification.capabilities),
                "profile_ids": list(classification.profile_ids),
                "contract": dict(classification.contract or {}),
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            plan_id=plan.plan_id,
            seed=authoritative_seed,
            adapter_name=self.adapter_name,
            protocol_version=PROTOCOL_VERSION,
            prerequisite_requirement_ids=list(plan.prerequisite_requirement_ids),
            resolved_requirements=[
                r.model_dump(mode="json") for r in plan.applicable_requirements
            ],
        )

        def _finish(
            observations: List[QualificationObservation],
            runtime_id: RuntimeIdentity,
            ulvo_meta: Dict[str, Any],
            notes: Optional[str] = None,
        ) -> QualificationRun:
            results: List[RequirementResult] = [
                evaluate_observation(o, expected_seed=authoritative_seed) for o in observations
            ]
            verdict = aggregate_qualification_verdict(results, plan.conflicts)
            finished_at = datetime.now()
            qrun = QualificationRun(
                id=run_uuid,
                run_kind="qualification",
                project_id=classification.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=plan.resolved_profile_ids,
                verdict=verdict,
                approved=approved,
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                runtime_identity=runtime_id,
                provenance=provenance,
                observations=observations,
                results=results,
                conflicts=plan.conflicts,
                evidence_dir=str(evidence_dir),
                ulvo_meta=ulvo_meta,
                notes=notes,
            )
            (evidence_dir / "qualification_receipt.json").write_text(
                qrun.model_dump_json(indent=2), encoding="utf-8"
            )
            return qrun

        base_runtime = RuntimeIdentity(runner_name=self.adapter_name, working_dir=str(resolved_root))

        # 1. Strict approval and plan-ID binding (no target command executes if missing/stale)
        if not approved:
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    not_executed_reason="Qualification plan not approved for execution.",
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"approved": False}, notes="Qualification execution blocked: plan not approved.")

        if not expected_plan_id:
            reason = (
                "Approval requires an explicit --plan-id matching the inspected qualification plan "
                f"(current plan_id={plan.plan_id})."
            )
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"missing_plan_id": True, "actual_plan_id": plan.plan_id}, notes=reason)

        if expected_plan_id != plan.plan_id:
            reason = (
                f"Approval plan mismatch: approved plan_id={expected_plan_id} "
                f"does not match current resolved plan_id={plan.plan_id}. Re-inspect plan before approving."
            )
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(
                obs,
                base_runtime,
                {"plan_id_mismatch": True, "expected_plan_id": expected_plan_id, "actual_plan_id": plan.plan_id},
                notes=reason,
            )

        if plan.conflicts:
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason="Blocked by conflicting qualification requirements.",
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"conflicts": plan.conflicts}, notes="; ".join(plan.conflicts))

        if plan.contract_issues:
            reason = "; ".join(plan.contract_issues)
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"contract_issues": plan.contract_issues}, notes=reason)

        # 2. ULVO environment prerequisite checks (fail closed, zero system-Python fallback)
        if not self.ulvo_bin:
            reason = "ULVO binary not found on PATH; cannot execute numerical qualification without ULVO."
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"ulvo_missing": True}, notes=reason)

        manifest_path = resolved_root / ".ulvo" / "manifest.toml"
        if not manifest_path.is_file():
            reason = (
                f"Missing ULVO manifest at {manifest_path}; refusing to run without "
                "an approved ULVO environment."
            )
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"manifest_missing": True}, notes=reason)

        runtime_id, probe_meta, probe_error, _ulvo_env_dir, probe_paths = resolve_ulvo_runtime(
            ulvo_bin=self.ulvo_bin,
            ulvo_env=self._ulvo_env,
            resolved_root=resolved_root,
            evidence_dir=evidence_dir,
            runner_name=self.adapter_name,
            timeout_seconds=self.timeout_seconds,
        )

        if probe_error is not None:
            obs = []
            for r in plan.applicable_requirements:
                if r.check_kind == "ulvo.runtime_resolve":
                    obs.append(
                        QualificationObservation(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            launch_error=probe_error,
                            timed_out=bool(probe_meta.get("timed_out")),
                            stdout_path=probe_paths.get("stdout"),
                            stderr_path=probe_paths.get("stderr"),
                            ulvo_meta_path=probe_paths.get("meta"),
                        )
                    )
                else:
                    obs.append(
                        QualificationObservation(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            blocked_reason=f"Blocked: ULVO runtime resolution failed ({probe_error}).",
                        )
                    )
            return _finish(obs, runtime_id, probe_meta, notes=probe_error)

        contract = classification.contract or {}
        raw_binding = contract.get("binding")
        normalized_binding: Optional[Dict[str, Any]] = None
        bridge_file: Optional[Path] = None
        if raw_binding is not None:
            normalized_binding, b_issues = validate_binding_contract(raw_binding)
            if b_issues or normalized_binding is None:
                reason = "; ".join(b_issues or ["Invalid product binding."])
                obs = [
                    QualificationObservation(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        blocked_reason=reason,
                    )
                    for r in plan.applicable_requirements
                ]
                return _finish(obs, runtime_id, {"binding_issues": b_issues}, notes=reason)
            bridge_src, bridge_ver, bridge_hash = load_python_callable_bridge()
            bridge_file = evidence_dir / "_utavo_python_callable_bridge.py"
            bridge_file.write_text(bridge_src, encoding="utf-8")
            provenance.binding_summary = normalized_binding
            provenance.bridge_version = bridge_ver
            provenance.bridge_hash = bridge_hash
            ep_argv, ep_err = None, None
            extra_args, args_err = [], None
        else:
            ep_argv, ep_err = validate_entrypoint(contract.get("entrypoint"))
            extra_args, args_err = validate_arg_vector(
                contract.get("adapter_args"), "adapter_args", allow_empty=True
            )

        observations: List[QualificationObservation] = []
        for req in plan.applicable_requirements:
            if req.adapter_type not in {self.adapter_name, "ulvo_runtime"}:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        unsupported_reason=(
                            f"Requirement requires adapter '{req.adapter_type}', "
                            f"which is not supported by '{self.adapter_name}'."
                        ),
                    )
                )
                continue

            if req.check_kind == "ulvo.runtime_resolve":
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        exit_code=0,
                        stdout_path=probe_paths.get("stdout"),
                        stderr_path=probe_paths.get("stderr"),
                        ulvo_meta_path=probe_paths.get("meta"),
                    )
                )
                continue

            if req.check_kind == "dl.root_exists":
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        exit_code=0 if resolved_root.is_dir() else 1,
                    )
                )
                continue

            if normalized_binding is None:
                if ep_err or ep_argv is None:
                    observations.append(
                        QualificationObservation(
                            requirement_id=req.requirement_id,
                            requirement_version=req.requirement_version,
                            level=req.level,
                            mandatory=req.mandatory,
                            adapter_type=req.adapter_type,
                            check_kind=req.check_kind,
                            blocked_reason=ep_err or "Missing entrypoint in contract.",
                        )
                    )
                    continue

                if args_err or extra_args is None:
                    observations.append(
                        QualificationObservation(
                            requirement_id=req.requirement_id,
                            requirement_version=req.requirement_version,
                            level=req.level,
                            mandatory=req.mandatory,
                            adapter_type=req.adapter_type,
                            check_kind=req.check_kind,
                            blocked_reason=args_err or "Invalid adapter_args in contract.",
                        )
                    )
                    continue

            if req.check_kind.startswith("dl.gradient."):
                cases = generate_gradient_reference_cases(req.check_kind, seed=authoritative_seed)
            elif req.check_kind.startswith("dl.training."):
                cases = generate_training_reference_cases(req.check_kind, seed=authoritative_seed)
            else:
                cases = generate_reference_cases(req.check_kind, seed=authoritative_seed)
            if not cases:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        unsupported_reason=f"No reference case generator for check_kind '{req.check_kind}'.",
                    )
                )
                continue

            safe_req_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", req.requirement_id)
            case_observations: List[Dict[str, Any]] = []
            total_dur_ms = 0.0
            last_stdout_path: Optional[str] = None
            last_stderr_path: Optional[str] = None
            last_meta_path: Optional[str] = None
            last_argv: List[str] = []
            missing_op_err: Optional[str] = None

            for case in cases:
                req_payload: Dict[str, Any] = {
                    "protocol_version": PROTOCOL_VERSION,
                    "case_id": case["case_id"],
                    "operation": case["operation"],
                }
                if case.get("inputs") is not None:
                    req_payload["inputs"] = case["inputs"]
                if case.get("model") is not None:
                    req_payload["model"] = case["model"]
                if case.get("expression") is not None:
                    req_payload["expression"] = case["expression"]
                if case.get("differentiate_with_respect_to") is not None:
                    req_payload["differentiate_with_respect_to"] = case[
                        "differentiate_with_respect_to"
                    ]
                if case.get("dataset") is not None:
                    req_payload["dataset"] = case["dataset"]
                if case.get("loss") is not None:
                    req_payload["loss"] = case["loss"]
                if case.get("optimizer") is not None:
                    req_payload["optimizer"] = case["optimizer"]
                if case.get("steps") is not None:
                    req_payload["steps"] = case["steps"]
                if case.get("frozen_parameters") is not None:
                    req_payload["frozen_parameters"] = case["frozen_parameters"]
                prefix = f"{safe_req_id}__{case['case_id']}"

                if normalized_binding is not None and bridge_file is not None:
                    op_spec = normalized_binding["operations"].get(case["operation"])
                    if op_spec is None:
                        missing_op_err = (
                            f"Missing binding operation mapping for '{case['operation']}'."
                        )
                        break
                    stdin_obj = {
                        "request": req_payload,
                        "binding_op": {
                            **op_spec,
                            "expected_input_error_types": normalized_binding[
                                "expected_input_error_types"
                            ],
                        },
                        "project_root": str(resolved_root),
                    }
                    invoke_argv = ["python", str(bridge_file)]
                    stdin_str = json.dumps(stdin_obj)
                else:
                    assert ep_argv is not None and extra_args is not None
                    invoke_argv = ep_argv + extra_args
                    stdin_str = json.dumps(req_payload)

                res = run_ulvo_command(
                    ulvo_bin=self.ulvo_bin,
                    ulvo_env=self._ulvo_env,
                    resolved_root=resolved_root,
                    target_argv=invoke_argv,
                    evidence_dir=evidence_dir,
                    artifact_prefix=prefix,
                    timeout_seconds=self.timeout_seconds,
                    stdin_text=stdin_str,
                )
                total_dur_ms += float(res["duration_ms"])
                last_stdout_path = res["stdout_path"]
                last_stderr_path = res["stderr_path"]
                last_meta_path = res["meta_path"]
                last_argv = res["command_argv"]

                case_observations.append(
                    {
                        "case_id": case["case_id"],
                        "seed": case["seed"],
                        "operation": case["operation"],
                        "model": case.get("model"),
                        "expression": case.get("expression"),
                        "differentiate_with_respect_to": case.get(
                            "differentiate_with_respect_to"
                        ),
                        "dataset": case.get("dataset"),
                        "loss": case.get("loss"),
                        "optimizer": case.get("optimizer"),
                        "steps": case.get("steps"),
                        "frozen_parameters": case.get("frozen_parameters"),
                        "inputs": case.get("inputs"),
                        "expect_error": case["expect_error"],
                        "exit_code": res["exit_code"],
                        "timed_out": res["timed_out"],
                        "launch_error": res["launch_error"],
                        "raw_stdout": res["stdout"],
                        "raw_stderr": res["stderr"],
                        "stdout_path": res["stdout_path"],
                        "stderr_path": res["stderr_path"],
                        "ulvo_meta_path": res["meta_path"],
                    }
                )

            if missing_op_err is not None:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        blocked_reason=missing_op_err,
                    )
                )
                continue

            cases_file = evidence_dir / f"{safe_req_id}.cases.json"
            cases_file.write_text(json.dumps(case_observations, indent=2), encoding="utf-8")

            observations.append(
                QualificationObservation(
                    requirement_id=req.requirement_id,
                    requirement_version=req.requirement_version,
                    level=req.level,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    command_argv=last_argv,
                    duration_ms=total_dur_ms,
                    stdout_path=last_stdout_path,
                    stderr_path=last_stderr_path,
                    ulvo_meta_path=last_meta_path,
                    extra={
                        "protocol_version": PROTOCOL_VERSION,
                        "seed": authoritative_seed,
                        "cases_file": str(cases_file),
                        "case_observations": case_observations,
                    },
                )
            )

        return _finish(observations, runtime_id, probe_meta)
