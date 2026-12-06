"""Native non-circular qualification adapter for runtime orchestrators (`systems.runtime_orchestrator`)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from ..models.policy import ExecutionPolicy
from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from ..models.testing import RuntimeIdentity
from .constants import DEFAULT_SEED, PROTOCOL_VERSION
from .process_control import run_bounded_command
from .qualification_evaluator import aggregate_qualification_verdict
from .runtime_orchestrator_reference import evaluate_runtime_orchestrator_observations
from .ulvo_runner import capture_source_identity


def _sha256_file(p: Path) -> Optional[str]:
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class NativeRuntimeOrchestratorAdapter:
    """Independently qualifies a candidate runtime orchestrator binary in isolated disposable vaults."""

    def __init__(
        self,
        evidence_root: Path,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.timeout_seconds = timeout_seconds
        self.seed = seed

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
        binding = (classification.contract or {}).get("orchestrator_binding") or {}
        bin_cmd: List[str] = list(binding.get("binary_command") or [])
        bin_path = Path(bin_cmd[0]) if bin_cmd else None
        bin_sha = _sha256_file(bin_path) if bin_path else None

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
            plan_id=plan.plan_id,
            seed=self.seed,
            adapter_name="native_runtime_orchestrator",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={"binary_command": bin_cmd, "binary_sha256": bin_sha},
            prerequisite_requirement_ids=list(plan.prerequisite_requirement_ids),
            resolved_requirements=[
                {"id": r.requirement_id, "version": r.requirement_version, "adapter": r.adapter_type}
                for r in plan.applicable_requirements
            ],
        )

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
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Orchestrator qualification blocked: explicit approval and exact plan_id required.",
            )

        if not bin_cmd:
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: orchestrator_binding.binary_command is empty.",
            )

        # Create isolated disposable vault, config, valid fixture project, and manifestless project
        iso_vault = ev_dir / "isolated_vault"
        iso_cfg = ev_dir / "isolated_config"
        iso_proj = ev_dir / "fixture_valid"
        iso_nomanifest = ev_dir / "fixture_no_manifest"
        for d in (iso_vault, iso_cfg, iso_proj, iso_nomanifest):
            d.mkdir(parents=True, exist_ok=True)

        (iso_proj / "pyproject.toml").write_text('[project]\nname = "orch-fixture"\nversion = "0.1.0"\n', encoding="utf-8")
        (iso_proj / ".ulvo").mkdir(exist_ok=True)
        (iso_proj / ".ulvo" / "manifest.toml").write_text(
            'schema_version = 1\n\n[project]\nname = "orch-fixture"\nversion = "0.1.0"\necosystem = "python"\n\n[runtimes]\npython = ">=3.11"\n',
            encoding="utf-8",
        )
        (iso_proj / "ok.py").write_text("print('ORCH_OK_MARKER')\n", encoding="utf-8")
        (iso_proj / "fail7.py").write_text("import sys; sys.exit(7)\n", encoding="utf-8")
        (iso_nomanifest / "plain.py").write_text("print('SHOULD_NOT_RUN')\n", encoding="utf-8")

        sentinel = iso_vault / "sentinel_do_not_delete.txt"
        sentinel.write_text("keep-me\n", encoding="utf-8")

        env = dict(os.environ)
        if binding.get("extra_path"):
            env["PATH"] = str(binding["extra_path"]) + os.pathsep + env.get("PATH", "")

        iso_flags = ["--vault-root", str(iso_vault), "--config-root", str(iso_cfg)]
        pol = ExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=262_144,
            max_stderr_bytes=262_144,
            enforce_process_tree_cleanup=True,
        )

        observations: List[QualificationObservation] = []
        results: List[RequirementResult] = []

        for r in plan.applicable_requirements:
            rt0 = time.monotonic()
            if r.adapter_type == "ulvo_runtime":
                ok_bin = bool(bin_path and bin_path.is_file())
                results.append(
                    RequirementResult(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        verdict=RequirementVerdict.PASSED if ok_bin else RequirementVerdict.BLOCKED,
                        exit_code=0 if ok_bin else 1,
                        duration_ms=(time.monotonic() - rt0) * 1000.0,
                        message="Native direct orchestrator harness verified candidate binary path." if ok_bin else "Candidate binary not found.",
                    )
                )
                continue
            raw_obs: Dict[str, Any]
            if r.check_kind == "orchestrator.binary_and_version_identity":
                res = run_bounded_command(bin_cmd + ["--version"], cwd=ev_dir, policy=pol, env=env)
                raw_obs = {
                    "binary_exists": bool(bin_path and bin_path.exists()),
                    "binary_sha256": bin_sha,
                    "exit_code": res.exit_code,
                    "version_output": res.stdout.strip(),
                    "stderr": res.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.exit_code_fidelity":
                r_ok = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_proj), "python", "ok.py"],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                r_f7 = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_proj), "python", "fail7.py"],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                raw_obs = {
                    "zero_exit_code": r_ok.exit_code,
                    "zero_stdout_marker_present": "ORCH_OK_MARKER" in r_ok.stdout,
                    "nonzero_exit_code": r_f7.exit_code,
                    "ok_stderr": r_ok.stderr[:1024],
                    "fail_stderr": r_f7.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.missing_manifest_fail_closed":
                r_nm = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_nomanifest), "python", "plain.py"],
                    cwd=iso_nomanifest,
                    policy=pol,
                    env=env,
                )
                raw_obs = {
                    "exit_code": r_nm.exit_code,
                    "stdout": r_nm.stdout[:1024],
                    "stderr": r_nm.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.structured_json_receipt":
                json_subcmd = list(binding.get("json_status_args") or ["--json", "cache", "status"])
                r_js = run_bounded_command(bin_cmd + iso_flags + json_subcmd, cwd=iso_proj, policy=pol, env=env)
                raw_obs = {
                    "exit_code": r_js.exit_code,
                    "stdout": r_js.stdout[:4096],
                    "stderr": r_js.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.reclamation_plan_readonly_safety":
                dry_subcmd = list(binding.get("dry_run_reclaim_args") or ["--json", "cache", "clear"])
                r_dr = run_bounded_command(bin_cmd + iso_flags + dry_subcmd, cwd=iso_proj, policy=pol, env=env)
                raw_obs = {
                    "exit_code": r_dr.exit_code,
                    "sentinel_preserved": sentinel.is_file() and sentinel.read_text(encoding="utf-8") == "keep-me\n",
                    "stdout": r_dr.stdout[:2048],
                    "stderr": r_dr.stderr[:1024],
                }
            else:
                raw_obs = {"error": f"Unknown orchestrator check_kind {r.check_kind!r}"}

            ev_file = ev_dir / f"{r.requirement_id.replace('.', '_')}_orch.json"
            ev_file.write_text(json.dumps(raw_obs, indent=2), encoding="utf-8")
            verdict, msg, details = evaluate_runtime_orchestrator_observations(r.check_kind, raw_obs)
            details = dict(details)
            details["cases_file"] = str(ev_file)
            dur = (time.monotonic() - rt0) * 1000.0
            observations.append(
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                    stdout_path=str(ev_file),
                    duration_ms=dur,
                    extra=raw_obs,
                )
            )
            results.append(
                RequirementResult(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    verdict=verdict,
                    exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                    duration_ms=dur,
                    message=msg,
                    stdout_path=str(ev_file),
                    details=details,
                )
            )

        agg = aggregate_qualification_verdict(results, plan.conflicts)
        qrun = QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=agg,
            approved=True,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime_identity=RuntimeIdentity(working_dir=str(root_resolved)),
            provenance=prov,
            observations=observations,
            results=results,
            evidence_dir=str(ev_dir),
        )
        (ev_dir / "qualification_receipt.json").write_text(
            qrun.model_dump_json(indent=2), encoding="utf-8"
        )
        return qrun
