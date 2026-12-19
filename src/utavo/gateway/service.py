"""Transport-independent UTAVO Agent Gateway (UAG) service.

Reuses core UTAVO services (`ProjectService`, `QualificationService`, `VerificationService`,
`TestingService`) and persistence without creating any parallel engine, registry, or DB.
"""

import base64
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from ..execution.bindings import SUPPORTED_BINDING_TYPES
from ..execution.constants import DEFAULT_SEED
from ..execution.ulvo_runner import capture_source_identity, source_identities_match
from ..models.qualification import RequirementVerdict
from ..models.testing import RunStatus, TestItemStatus
from ..models.verification import (
    OverallVerificationVerdict,
    PartialVerificationVerdict,
    VerificationPolicy,
)
from ..persistence.database import Database
from ..services.comparison_service import ComparisonService
from ..services.project_service import ProjectNotFoundError, ProjectService
from ..services.qualification_service import QualificationService
from ..services.testing_service import TestingService
from ..services.verification_service import VerificationService
from .contracts import (
    GATEWAY_PROTOCOL_VERSION,
    OPERATION_SCHEMAS,
    DetailLevel,
    GatewayErrorCode,
    GatewayResponse,
)

_MAX_EVIDENCE_BYTES = 65536
_UNSAFE_ARTIFACT_CHARS = ("..", "/", "\\", "\x00")


def _safe_req_filename(req_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", req_id)


def _is_within_dir(candidate: Path, base_dir: Path) -> bool:
    try:
        resolved_base = base_dir.resolve()
        resolved_cand = candidate.resolve()
        return resolved_cand.is_relative_to(resolved_base)
    except (OSError, ValueError):
        return False


class AgentGateway:
    """Bounded, deterministic, AI-native interaction layer over UTAVO core services."""

    def __init__(
        self,
        database: Database,
        project_service: Optional[ProjectService] = None,
        qualification_service: Optional[QualificationService] = None,
        testing_service: Optional[TestingService] = None,
        verification_service: Optional[VerificationService] = None,
        evidence_root: Optional[Path] = None,
        ulvo_bin: Optional[str] = None,
    ):
        self.db = database
        self.project_service = project_service or ProjectService(database)
        self.qualification_service = qualification_service or QualificationService(
            database,
            project_service=self.project_service,
            evidence_root=evidence_root,
            ulvo_bin=ulvo_bin,
        )
        self.testing_service = testing_service or TestingService(
            database,
            project_service=self.project_service,
            evidence_root=evidence_root,
        )
        self.verification_service = verification_service or VerificationService(
            database,
            project_service=self.project_service,
            qualification_service=self.qualification_service,
            testing_service=self.testing_service,
            evidence_root=evidence_root,
            ulvo_bin=ulvo_bin,
        )
        self.comparison_service = ComparisonService(
            qualification_service=self.qualification_service,
            testing_service=self.testing_service,
            verification_service=self.verification_service,
        )

    def _catalog_meta(self) -> Dict[str, str]:
        cat = self.qualification_service.catalog
        return {"catalog_version": cat.version, "catalog_hash": cat.content_hash}

    def _ok(self, operation: str, result: Any, **kwargs: Any) -> GatewayResponse:
        return GatewayResponse(
            operation=operation,
            ok=True,
            error_code=GatewayErrorCode.OK,
            **self._catalog_meta(),
            result=result,
            **kwargs,
        )

    def _err(
        self, operation: str, code: GatewayErrorCode, message: str, **kwargs: Any
    ) -> GatewayResponse:
        return GatewayResponse(
            operation=operation,
            ok=False,
            error_code=code,
            message=message,
            **self._catalog_meta(),
            **kwargs,
        )

    # ------------------------------------------------------------------
    # 1. Capability Discovery
    # ------------------------------------------------------------------

    def discover_capabilities(self) -> GatewayResponse:
        cat = self.qualification_service.catalog
        profiles = [
            {
                "id": p.id,
                "version": p.version,
                "domain": p.domain,
                "category": p.category,
                "mandatory_count": len(p.mandatory_requirement_ids),
                "prerequisite_requirement_ids": list(p.prerequisite_requirement_ids),
            }
            for p in cat.list_profiles()
        ]
        from .. import __version__ as _utavo_version
        from ..execution.providers import detect_ulvo_provider, discover_runtimes

        ulvo_probe = detect_ulvo_provider()
        runtimes = [r.tool for r in discover_runtimes(include_versions=False) if r.available]
        payload = {
            "package_version": _utavo_version,
            "gateway_protocol_versions": [GATEWAY_PROTOCOL_VERSION],
            "catalog_version": cat.version,
            "catalog_hash": cat.content_hash,
            "operations": sorted(OPERATION_SCHEMAS.keys()),
            "operation_schemas": OPERATION_SCHEMAS,
            "profiles": profiles,
            "supported_binding_types": sorted(set(SUPPORTED_BINDING_TYPES) | {"dl_model_binding"}),
            "standalone_capable": True,
            "ulvo_required": False,
            "execution_providers": {
                "default_mode": "auto",
                "supported_modes": ["auto", "native", "ulvo"],
                "native": {"available": True, "discovered_runtimes": runtimes},
                "ulvo": ulvo_probe.model_dump(mode="json"),
            },
            "execution_mechanisms": [
                "native_execution_provider",
                "ulvo_native_agent",
                "ulvo_cli_session",
                "ulvo_cli",
                "ulvo_dl_model_experiment",
                "ulvo_dl_numerical",
                "ulvo_db_relational",
                "ulvo_http_api",
                "ulvo_lifecycle",
                "ulvo_systems_utility",
                "native_runtime_orchestrator",
                "ulvo_pytest",
            ],
            "approval_requirements": {
                "read_only_operations_require_approval": False,
                "execution_requires_explicit_approval": True,
                "execution_requires_exact_consolidated_plan_id": True,
                "l4_suites_require_suite_approval": True,
                "trust_note": (
                    "Passing approved=true over a local CLI/SDK call confirms explicit plan-ID "
                    "binding; it is not cryptographic proof of human identity."
                ),
            },
            "implemented_capabilities": [
                "centralized_qualification_catalog",
                "multi_domain_classification",
                "consolidated_product_verification",
                "qualification_first_and_diagnostic_continue_policies",
                "python_callable_and_structured_protocol_bindings",
                "paginated_classified_failure_extraction",
                "bounded_seek_read_evidence_retrieval",
                "lossless_base64_evidence_pagination",
                "qualification_and_consolidated_run_comparison",
                "targeted_retest_planning_and_partial_execution",
                "verification_status_and_deterministic_next_hints",
                "cli_json_agent_transport",
                "local_stdio_mcp_server",
            ],
            "implemented_dl_scope": [
                "pytorch_model_forward_training_checkpoint_behavioral_probes_via_dl_model_binding",
                "static_dl_structural_and_manifest_checks",
                "deterministic_non_git_content_manifest_provenance",
            ],
            "unsupported_capabilities": [
                "arbitrary_shell_or_python_execution",
                "unrestricted_filesystem_access",
                "gpu_cuda_hardware_certification",
                "comprehensive_pytorch_tensorflow_framework_qualification",
                "dataset_generalization_or_training_convergence_certification",
                "ai_agent_benchmark_evaluation",
                "os_level_container_sandboxing",
            ],
        }
        return self._ok("discover_capabilities", payload, message="Capabilities discovered.")

    def inspect_providers(
        self,
        project_id: Optional[str] = None,
        execution_mode: Optional[str] = None,
    ) -> GatewayResponse:
        from ..execution.providers import (
            ProviderUnavailableError,
            detect_ulvo_provider,
            discover_runtimes,
            resolve_execution_mode,
            select_execution_provider,
        )

        project_root = None
        if project_id:
            try:
                proj = self.project_service.get_by_id(UUID(project_id))
                project_root = proj.path
            except Exception as exc:
                return self._err("inspect_providers", GatewayErrorCode.NOT_FOUND, str(exc))

        resolved_mode, source = resolve_execution_mode(invocation_mode=execution_mode, project_root=project_root)
        ulvo_probe = detect_ulvo_provider()
        runtimes = [r.model_dump(mode="json") for r in discover_runtimes(include_versions=True)]
        try:
            provider, selection = select_execution_provider(
                mode=execution_mode,
                project_root=project_root,
                require_ulvo_manifest=bool(project_root),
            )
            return self._ok(
                "inspect_providers",
                {
                    "requested_mode": resolved_mode.value,
                    "precedence_source": source,
                    "selection": selection.model_dump(mode="json"),
                    "capabilities": provider.capabilities(),
                    "ulvo": ulvo_probe.model_dump(mode="json"),
                    "runtimes": runtimes,
                },
                message="Execution providers inspected.",
            )
        except ProviderUnavailableError as exc:
            return self._err("inspect_providers", GatewayErrorCode.BLOCKED, str(exc))

    def discover_environments(
        self,
        project_id: str,
        python_executable: Optional[str] = None,
    ) -> GatewayResponse:
        from ..execution.providers import discover_project_environments

        try:
            proj = self.project_service.get_by_id(UUID(project_id))
        except Exception as exc:
            return self._err("discover_environments", GatewayErrorCode.NOT_FOUND, str(exc))
        envs = [e.model_dump(mode="json") for e in discover_project_environments(proj.path, explicit_python=python_executable)]
        return self._ok(
            "discover_environments",
            {"project_id": str(proj.id), "project_root": str(proj.path), "environments": envs},
            message="Project environments discovered (read-only).",
        )


    def register_project(self, path: str, name: Optional[str] = None) -> GatewayResponse:
        try:
            proj = self.project_service.register(path=Path(path), name=name)
            return self._ok(
                "register_project",
                {"id": str(proj.id), "name": proj.name, "path": str(proj.path)},
                message="Project registered.",
            )
        except Exception as exc:
            return self._err("register_project", GatewayErrorCode.INVALID_INPUT, str(exc))

    def classify_project(
        self,
        project_id: str,
        domains: List[str],
        categories: List[str],
        capabilities: Optional[List[str]] = None,
        contract: Optional[Dict[str, Any]] = None,
    ) -> GatewayResponse:
        try:
            uid = UUID(project_id)
            cls = self.qualification_service.classify_project(
                uid,
                domains=list(domains),
                categories=list(categories),
                capabilities=list(capabilities or []),
                contract=dict(contract or {}),
            )
            return self._ok(
                "classify_project",
                cls.model_dump(mode="json"),
                message="Project classified.",
            )
        except Exception as exc:
            return self._err("classify_project", GatewayErrorCode.INVALID_INPUT, str(exc))

    # ------------------------------------------------------------------
    # 2. Project Discovery & Inspection
    # ------------------------------------------------------------------

    def find_project(
        self,
        query: Optional[str] = None,
        path: Optional[str] = None,
        limit: int = 25,
    ) -> GatewayResponse:
        if limit < 1 or limit > 200:
            return self._err("find_project", GatewayErrorCode.INVALID_INPUT, "limit must be in [1, 200].")
        projects = self.project_service.list_all()
        if path:
            target = str(Path(path).resolve()).lower()
            projects = [p for p in projects if str(p.path.resolve()).lower() == target]
        if query:
            q = query.lower()
            projects = [
                p
                for p in projects
                if q in (p.name or "").lower() or q in str(p.path).lower() or q in str(p.id).lower()
            ]
        total = len(projects)
        sliced = projects[:limit]
        items = [
            {
                "id": str(p.id),
                "name": p.name,
                "path": str(p.path),
                "registered_at": p.registered_at.isoformat(),
            }
            for p in sliced
        ]
        omitted = ["additional_projects"] if total > limit else []
        return self._ok(
            "find_project",
            {"total_matches": total, "returned": len(items), "projects": items},
            omitted_fields=omitted,
            retrieval_hint="Increase limit or refine query/path." if omitted else None,
        )

    def inspect_project(
        self, project_id: str, detail: DetailLevel = DetailLevel.COMPACT
    ) -> GatewayResponse:
        try:
            pid = UUID(project_id)
            proj = self.project_service.get_by_id(pid)
        except (ValueError, ProjectNotFoundError) as exc:
            return self._err("inspect_project", GatewayErrorCode.NOT_FOUND, str(exc))

        try:
            cls = self.qualification_service.get_classification(pid)
            cls_data: Optional[Dict[str, Any]] = {
                "domains": cls.domains,
                "categories": cls.categories,
                "capabilities": cls.capabilities,
                "profile_ids": cls.profile_ids,
                "has_binding": "binding" in (cls.contract or {}),
            }
            if detail == DetailLevel.FULL:
                cls_data["contract"] = cls.contract
        except ValueError:
            cls_data = None

        suites = [
            {
                "suite_id": str(s.id),
                "name": s.name,
                "target_path": s.target_path,
                "approved": s.approved,
            }
            for s in self.testing_service.list_suites(project_id=pid)
        ]
        recent_v = self.verification_service.list_runs(project_id=pid)[:5]
        recent_runs = [
            {
                "run_id": str(r.id),
                "overall_verdict": r.overall_verdict.value,
                "qualification_verdict": r.qualification_verdict.value,
                "l4_verdict": r.l4_verdict.value,
                "policy": r.policy.value,
                "started_at": r.started_at.isoformat(),
            }
            for r in recent_v
        ]
        omitted = ["classification.contract"] if (cls_data and detail != DetailLevel.FULL) else []
        return self._ok(
            "inspect_project",
            {
                "project": {"id": str(proj.id), "name": proj.name, "path": str(proj.path)},
                "classification": cls_data,
                "suites": suites,
                "recent_verification_runs": recent_runs,
            },
            detail_level=detail,
            omitted_fields=omitted,
            retrieval_hint="Use detail=full to include raw classification contract." if omitted else None,
        )

    # ------------------------------------------------------------------
    # 3. Catalog Search
    # ------------------------------------------------------------------

    def search_catalog(
        self,
        domain: Optional[str] = None,
        category: Optional[str] = None,
        level: Optional[str] = None,
        query: Optional[str] = None,
        limit: int = 50,
    ) -> GatewayResponse:
        if limit < 1 or limit > 200:
            return self._err("search_catalog", GatewayErrorCode.INVALID_INPUT, "limit must be in [1, 200].")
        cat = self.qualification_service.catalog
        profs = cat.list_profiles()
        if domain:
            profs = [p for p in profs if p.domain == domain]
        if category:
            profs = [p for p in profs if p.category == category]
        reqs = cat.list_requirements(level=level, domain=domain, category=category)
        if query:
            q = query.lower()
            profs = [p for p in profs if q in p.id.lower() or q in p.title.lower() or q in p.description.lower()]
            reqs = [r for r in reqs if q in r.id.lower() or q in r.title.lower() or q in r.description.lower()]

        total_reqs = len(reqs)
        sliced_reqs = reqs[:limit]
        omitted = ["additional_requirements"] if total_reqs > limit else []
        return self._ok(
            "search_catalog",
            {
                "profiles": [
                    {
                        "id": p.id,
                        "version": p.version,
                        "domain": p.domain,
                        "category": p.category,
                        "mandatory_count": len(p.mandatory_requirement_ids),
                        "prerequisites": list(p.prerequisite_requirement_ids),
                    }
                    for p in profs
                ],
                "total_requirements": total_reqs,
                "requirements": [
                    {
                        "id": r.id,
                        "version": r.version,
                        "level": r.level.value,
                        "mandatory": r.mandatory,
                        "adapter_type": r.adapter_type,
                        "check_kind": r.check_kind,
                        "title": r.title,
                    }
                    for r in sliced_reqs
                ],
            },
            omitted_fields=omitted,
            retrieval_hint="Increase limit or narrow domain/category/query." if omitted else None,
        )

    # ------------------------------------------------------------------
    # 4. Plan Resolution, Inspection & Approved Execution
    # ------------------------------------------------------------------

    def resolve_verification_plan(
        self,
        project_id: str,
        suite_ids: Optional[List[str]] = None,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        seed: int = DEFAULT_SEED,
        detail: DetailLevel = DetailLevel.COMPACT,
        pack_paths: Optional[List[str]] = None,
    ) -> GatewayResponse:
        try:
            pid = UUID(project_id)
            s_uuids = [UUID(s) for s in suite_ids] if suite_ids is not None else None
            cplan = self.verification_service.resolve_consolidated_plan(
                pid, suite_ids=s_uuids, policy=policy, seed=seed, pack_paths=pack_paths
            )
        except Exception as exc:
            code = GatewayErrorCode.NOT_FOUND if isinstance(exc, (ProjectNotFoundError, ValueError)) else GatewayErrorCode.INVALID_INPUT
            return self._err("resolve_verification_plan", code, str(exc))

        qplan = cplan.qualification_plan
        if detail == DetailLevel.FULL:
            res = cplan.model_dump(mode="json")
            omitted: List[str] = []
            hint = None
        elif detail == DetailLevel.STANDARD:
            res = {
                "consolidated_plan_id": cplan.consolidated_plan_id,
                "qualification_plan_id": qplan.plan_id,
                "project_id": str(cplan.project_id),
                "policy": cplan.policy.value,
                "seed": cplan.seed,
                "resolved_profile_ids": qplan.resolved_profile_ids,
                "applicable_requirement_ids": [r.requirement_id for r in qplan.applicable_requirements],
                "prerequisites": cplan.prerequisites,
                "selected_suites": [s.model_dump(mode="json") for s in cplan.selected_suites],
                "blocking_issues": cplan.blocking_issues,
                "verification_scope": cplan.verification_scope,
            }
            omitted = ["qualification_plan.non_applicable_requirements", "qualification_plan.applicable_requirements_full"]
            hint = "Use detail=full to inspect full requirement objects and non-applicable entries."
        else:
            res = {
                "consolidated_plan_id": cplan.consolidated_plan_id,
                "project_id": str(cplan.project_id),
                "policy": cplan.policy.value,
                "seed": cplan.seed,
                "resolved_profile_ids": qplan.resolved_profile_ids,
                "applicable_requirement_count": len(qplan.applicable_requirements),
                "prerequisite_count": len(cplan.prerequisites),
                "selected_suite_count": len(cplan.selected_suites),
                "ready_for_approval": len(cplan.blocking_issues) == 0,
                "blocking_issues": cplan.blocking_issues,
            }
            omitted = ["applicable_requirement_ids", "selected_suites", "non_applicable_requirements"]
            hint = "Use inspect_plan or detail=standard to view requirement IDs and suite details."

        return self._ok(
            "resolve_verification_plan",
            res,
            plan_id=cplan.consolidated_plan_id,
            detail_level=detail,
            omitted_fields=omitted,
            retrieval_hint=hint,
        )

    def inspect_plan(
        self,
        project_id: str,
        suite_ids: Optional[List[str]] = None,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        seed: int = DEFAULT_SEED,
        pack_paths: Optional[List[str]] = None,
    ) -> GatewayResponse:
        resp = self.resolve_verification_plan(
            project_id, suite_ids=suite_ids, policy=policy, seed=seed, detail=DetailLevel.STANDARD, pack_paths=pack_paths
        )
        if not resp.ok or not isinstance(resp.result, dict):
            return self._err("inspect_plan", resp.error_code, resp.message)
        blocking = resp.result.get("blocking_issues", [])
        resp.operation = "inspect_plan"
        resp.result["approval_contract"] = {
            "requires_explicit_approved_flag": True,
            "required_plan_id": resp.plan_id,
            "can_execute_if_approved": len(blocking) == 0,
        }
        return resp

    def execute_approved_plan(
        self,
        project_id: str,
        plan_id: Optional[str],
        approved: bool = False,
        suite_ids: Optional[List[str]] = None,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
        detail: DetailLevel = DetailLevel.COMPACT,
        pack_paths: Optional[List[str]] = None,
    ) -> GatewayResponse:
        if not approved:
            return self._err(
                "execute_approved_plan",
                GatewayErrorCode.APPROVAL_REQUIRED,
                "Execution refused: explicit approved=true and exact consolidated_plan_id are required.",
                plan_id=plan_id,
            )
        if not plan_id:
            return self._err(
                "execute_approved_plan",
                GatewayErrorCode.APPROVAL_REQUIRED,
                "Execution refused: missing required consolidated_plan_id.",
            )
        try:
            pid = UUID(project_id)
            s_uuids = [UUID(s) for s in suite_ids] if suite_ids is not None else None
            cplan = self.verification_service.resolve_consolidated_plan(
                pid, suite_ids=s_uuids, policy=policy, seed=seed, pack_paths=pack_paths
            )
        except Exception as exc:
            return self._err("execute_approved_plan", GatewayErrorCode.NOT_FOUND, str(exc))

        if plan_id != cplan.consolidated_plan_id:
            return self._err(
                "execute_approved_plan",
                GatewayErrorCode.PLAN_MISMATCH,
                (
                    f"Approval plan mismatch: supplied plan_id={plan_id!r} does not match "
                    f"current consolidated_plan_id={cplan.consolidated_plan_id!r}."
                ),
                plan_id=cplan.consolidated_plan_id,
            )

        vrun = self.verification_service.execute_verification(
            pid,
            approved=True,
            expected_plan_id=plan_id,
            suite_ids=s_uuids,
            policy=policy,
            timeout_seconds=timeout_seconds,
            seed=seed,
            pack_paths=pack_paths,
        )
        return self._format_verification_run("execute_approved_plan", vrun, detail)

    # ------------------------------------------------------------------
    # 5. Run Retrieval (Compact / Standard / Full)
    # ------------------------------------------------------------------

    def _format_verification_run(
        self, operation: str, vrun: Any, detail: DetailLevel
    ) -> GatewayResponse:
        failed_req_ids: List[str] = []
        blocked_req_ids: List[str] = []
        passed_reqs = 0
        total_reqs = 0
        if vrun.qualification_run_id:
            qrun = self.qualification_service.get_run(vrun.qualification_run_id)
            total_reqs = len(qrun.results)
            for r in qrun.results:
                if r.verdict == RequirementVerdict.PASSED:
                    passed_reqs += 1
                elif r.verdict in (RequirementVerdict.FAILED, RequirementVerdict.ERROR):
                    failed_req_ids.append(r.requirement_id)
                elif r.verdict in (
                    RequirementVerdict.BLOCKED,
                    RequirementVerdict.UNSUPPORTED,
                    RequirementVerdict.NOT_EXECUTED,
                ):
                    blocked_req_ids.append(r.requirement_id)

        if detail == DetailLevel.FULL:
            payload = vrun.model_dump(mode="json")
            if vrun.qualification_run_id:
                payload["qualification_run"] = self.qualification_service.get_run(
                    vrun.qualification_run_id
                ).model_dump(mode="json")
            payload["l4_runs"] = [
                self.testing_service.get_run(UUID(rid)).model_dump(mode="json")
                for rid in vrun.l4_run_ids
            ]
            omitted: List[str] = []
            hint = None
        elif detail == DetailLevel.STANDARD:
            payload = vrun.model_dump(mode="json")
            payload["requirement_counts"] = {
                "total": total_reqs,
                "passed": passed_reqs,
                "failed": len(failed_req_ids),
                "blocked": len(blocked_req_ids),
            }
            payload["failed_requirement_ids"] = failed_req_ids
            payload["blocked_requirement_ids"] = blocked_req_ids
            omitted = ["qualification_run.observations", "qualification_run.results", "l4_runs.items"]
            hint = "Use get_failures for failed items or detail=full for complete run records."
        else:
            payload = {
                "run_id": str(vrun.id),
                "consolidated_plan_id": vrun.consolidated_plan_id,
                "overall_verdict": vrun.overall_verdict.value,
                "qualification_verdict": vrun.qualification_verdict.value,
                "capability_verdict": vrun.capability_verdict,
                "l4_verdict": vrun.l4_verdict.value,
                "policy": vrun.policy.value,
                "qualification_run_id": str(vrun.qualification_run_id) if vrun.qualification_run_id else None,
                "l4_run_ids": list(vrun.l4_run_ids),
                "requirement_counts": {
                    "total": total_reqs,
                    "passed": passed_reqs,
                    "failed": len(failed_req_ids),
                    "blocked": len(blocked_req_ids),
                },
                "failed_requirement_ids": failed_req_ids,
                "blocked_requirement_ids": blocked_req_ids,
                "notes": vrun.notes,
            }
            omitted = ["source_identity", "evidence_refs", "qualification_run", "l4_runs"]
            hint = "Use get_failures(run_id) for failure diagnostics or get_evidence(qual_run_id, 'list') for raw artifacts."

        return self._ok(
            operation,
            payload,
            plan_id=vrun.consolidated_plan_id,
            run_id=str(vrun.id),
            detail_level=detail,
            omitted_fields=omitted,
            retrieval_hint=hint,
        )

    def get_run(
        self,
        run_id: str,
        run_kind: str = "verification",
        detail: DetailLevel = DetailLevel.COMPACT,
    ) -> GatewayResponse:
        try:
            rid = UUID(run_id)
        except ValueError:
            return self._err("get_run", GatewayErrorCode.INVALID_INPUT, f"Invalid UUID: {run_id!r}")

        if run_kind == "verification":
            try:
                vrun = self.verification_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_run", GatewayErrorCode.NOT_FOUND, str(exc))
            return self._format_verification_run("get_run", vrun, detail)

        if run_kind == "qualification":
            try:
                qrun = self.qualification_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_run", GatewayErrorCode.NOT_FOUND, str(exc))
            if detail == DetailLevel.FULL:
                return self._ok("get_run", qrun.model_dump(mode="json"), plan_id=qrun.plan_id, run_id=str(qrun.id), detail_level=detail)
            failed = [r.requirement_id for r in qrun.results if r.verdict in (RequirementVerdict.FAILED, RequirementVerdict.ERROR)]
            blocked = [r.requirement_id for r in qrun.results if r.verdict in (RequirementVerdict.BLOCKED, RequirementVerdict.UNSUPPORTED, RequirementVerdict.NOT_EXECUTED)]
            compact = {
                "run_id": str(qrun.id),
                "plan_id": qrun.plan_id,
                "verdict": qrun.verdict.value,
                "profile_ids": qrun.profile_ids,
                "total_requirements": len(qrun.results),
                "passed_count": sum(1 for r in qrun.results if r.verdict == RequirementVerdict.PASSED),
                "failed_requirement_ids": failed,
                "blocked_requirement_ids": blocked,
                "notes": qrun.notes,
            }
            return self._ok(
                "get_run",
                compact,
                plan_id=qrun.plan_id,
                run_id=str(qrun.id),
                detail_level=detail,
                omitted_fields=["observations", "results", "provenance"],
                retrieval_hint="Use get_failures(run_id, run_kind='qualification') or detail=full.",
            )

        if run_kind == "l4":
            try:
                trun = self.testing_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_run", GatewayErrorCode.NOT_FOUND, str(exc))
            if detail == DetailLevel.FULL:
                return self._ok("get_run", trun.model_dump(mode="json"), run_id=str(trun.id), detail_level=detail)
            compact = {
                "run_id": str(trun.id),
                "suite_id": str(trun.suite_id),
                "status": trun.status.value,
                "total": trun.total,
                "passed": trun.passed,
                "failed": trun.failed,
                "errors": trun.errors,
                "skipped": trun.skipped,
            }
            return self._ok(
                "get_run",
                compact,
                run_id=str(trun.id),
                detail_level=detail,
                omitted_fields=["items", "ulvo_meta"],
                retrieval_hint="Use get_failures(run_id, run_kind='l4') or detail=full.",
            )

        if run_kind == "retest":
            try:
                rrun = self.verification_service.get_retest_run(rid)
            except ValueError as exc:
                return self._err("get_run", GatewayErrorCode.NOT_FOUND, str(exc))
            return self._format_retest_run("get_run", rrun, detail)

        return self._err("get_run", GatewayErrorCode.INVALID_INPUT, f"Unsupported run_kind: {run_kind!r}")

    # ------------------------------------------------------------------
    # 6. Targeted Deterministic Failure Retrieval (Classified & Paginated)
    # ------------------------------------------------------------------

    def get_failures(
        self,
        run_id: str,
        run_kind: str = "verification",
        offset: int = 0,
        limit: int = 50,
    ) -> GatewayResponse:
        if offset < 0 or limit < 1 or limit > 200:
            return self._err(
                "get_failures",
                GatewayErrorCode.INVALID_INPUT,
                "offset must be >= 0 and limit must be in [1, 200].",
            )
        try:
            rid = UUID(run_id)
        except ValueError:
            return self._err("get_failures", GatewayErrorCode.INVALID_INPUT, f"Invalid UUID: {run_id!r}")

        failures: List[Dict[str, Any]] = []
        source_identity: Optional[Dict[str, Any]] = None
        qual_run_id: Optional[UUID] = None
        l4_run_ids: List[UUID] = []
        not_applicable_excluded = 0

        if run_kind == "verification":
            try:
                vrun = self.verification_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_failures", GatewayErrorCode.NOT_FOUND, str(exc))
            source_identity = vrun.source_identity
            qual_run_id = vrun.qualification_run_id
            l4_run_ids = [UUID(x) for x in vrun.l4_run_ids]
        elif run_kind == "retest":
            try:
                rrun = self.verification_service.get_retest_run(rid)
            except ValueError as exc:
                return self._err("get_failures", GatewayErrorCode.NOT_FOUND, str(exc))
            source_identity = rrun.source_identity
            qual_run_id = rrun.qualification_run_id
            l4_run_ids = [UUID(x) for x in rrun.l4_run_ids]
        elif run_kind == "qualification":
            qual_run_id = rid
        elif run_kind == "l4":
            l4_run_ids = [rid]
        else:
            return self._err("get_failures", GatewayErrorCode.INVALID_INPUT, f"Unsupported run_kind: {run_kind!r}")

        verdict_to_category = {
            RequirementVerdict.FAILED: "requirement_failure",
            RequirementVerdict.ERROR: "execution_error",
            RequirementVerdict.BLOCKED: "blocked_prerequisite",
            RequirementVerdict.UNSUPPORTED: "unsupported_requirement",
            RequirementVerdict.NOT_EXECUTED: "unexecuted_requirement",
        }

        if qual_run_id is not None:
            try:
                qrun = self.qualification_service.get_run(qual_run_id)
            except ValueError as exc:
                return self._err("get_failures", GatewayErrorCode.NOT_FOUND, str(exc))
            if source_identity is None and qrun.provenance:
                source_identity = qrun.provenance.source_identity
            for r in qrun.results:
                if r.verdict == RequirementVerdict.PASSED:
                    continue
                if r.verdict == RequirementVerdict.NOT_APPLICABLE:
                    not_applicable_excluded += 1
                    continue
                failed_cases = []
                for c in (r.details or {}).get("cases", []):
                    if c.get("status") != "passed":
                        entry: Dict[str, Any] = {
                            "case_id": c.get("case_id"),
                            "status": c.get("status"),
                            "reason": c.get("reason"),
                        }
                        for fld in (
                            "expected_output",
                            "observed_output",
                            "expected_gradients",
                            "observed_gradients",
                            "expected_final_loss",
                            "observed_final_loss",
                            "expected_steps",
                            "observed_results",
                            "max_abs_diff",
                        ):
                            if fld in c and c[fld] is not None:
                                entry[fld] = c[fld]
                        failed_cases.append(entry)
                failures.append(
                    {
                        "kind": "qualification_requirement",
                        "category": verdict_to_category.get(r.verdict, "requirement_failure"),
                        "run_id": str(qrun.id),
                        "requirement_id": r.requirement_id,
                        "verdict": r.verdict.value,
                        "message": r.message,
                        "exit_code": r.exit_code,
                        "failed_cases": failed_cases,
                        "evidence_ref": f"cases:{r.requirement_id}" if (r.details or {}).get("cases_file") else f"stdout:{r.requirement_id}",
                    }
                )

        for l4_id in l4_run_ids:
            try:
                trun = self.testing_service.get_run(l4_id)
            except ValueError as exc:
                return self._err("get_failures", GatewayErrorCode.NOT_FOUND, str(exc))
            item_failures_for_run = 0
            for item in trun.items:
                if item.status in (TestItemStatus.FAILED, TestItemStatus.ERROR):
                    item_failures_for_run += 1
                    failures.append(
                        {
                            "kind": "l4_test_item",
                            "category": "l4_test_failure",
                            "run_id": str(trun.id),
                            "suite_id": str(trun.suite_id),
                            "test_name": item.name,
                            "verdict": item.status.value,
                            "message": item.message,
                            "evidence_ref": "l4_stdout",
                        }
                    )
            if item_failures_for_run == 0 and trun.status in (
                RunStatus.FAILED,
                RunStatus.ERROR,
                RunStatus.BLOCKED,
                RunStatus.NO_TESTS,
                RunStatus.INCONCLUSIVE,
            ):
                failures.append(
                    {
                        "kind": "l4_run_failure",
                        "category": "l4_run_level_failure",
                        "run_id": str(trun.id),
                        "suite_id": str(trun.suite_id),
                        "verdict": trun.status.value,
                        "message": (
                            trun.notes
                            or f"L4 run ended with status '{trun.status.value}' without individual failed test items."
                        ),
                        "evidence_ref": "l4_stderr" if trun.stderr_path else "l4_stdout",
                    }
                )

        # Deterministic stable ordering across pages
        failures.sort(
            key=lambda f: (
                f["kind"],
                f.get("run_id", ""),
                f.get("requirement_id") or f.get("test_name") or f.get("suite_id") or "",
            )
        )

        category_counts: Dict[str, int] = {}
        for f in failures:
            cat_name = f["category"]
            category_counts[cat_name] = category_counts.get(cat_name, 0) + 1

        total = len(failures)
        sliced = failures[offset : offset + limit]
        has_more = (offset + len(sliced)) < total
        next_offset = (offset + len(sliced)) if has_more else None
        omitted = ["additional_failures"] if has_more else []
        hint = (
            f"Pass offset={next_offset} to retrieve the next page of failures."
            if has_more
            else ("Use get_evidence(run_id, artifact_id) with an item's evidence_ref." if sliced else None)
        )
        return self._ok(
            "get_failures",
            {
                "run_id": run_id,
                "run_kind": run_kind,
                "offset": offset,
                "limit": limit,
                "total_failures": total,
                "returned": len(sliced),
                "has_more": has_more,
                "next_offset": next_offset,
                "not_applicable_excluded": not_applicable_excluded,
                "category_counts": category_counts,
                "source_identity": source_identity,
                "failures": sliced,
            },
            run_id=run_id,
            omitted_fields=omitted,
            retrieval_hint=hint,
        )

    # ------------------------------------------------------------------
    # 7. Safe Bounded Evidence Access (Seek/Read + Lossless Base64)
    # ------------------------------------------------------------------

    def get_evidence(
        self,
        run_id: str,
        artifact_id: str = "list",
        run_kind: str = "qualification",
        offset: int = 0,
        max_bytes: int = 4096,
        encoding: str = "utf-8",
    ) -> GatewayResponse:
        if offset < 0 or max_bytes < 1 or max_bytes > _MAX_EVIDENCE_BYTES:
            return self._err(
                "get_evidence",
                GatewayErrorCode.INVALID_INPUT,
                f"offset must be >= 0 and max_bytes in [1, {_MAX_EVIDENCE_BYTES}].",
            )
        if encoding not in ("utf-8", "base64"):
            return self._err(
                "get_evidence",
                GatewayErrorCode.INVALID_INPUT,
                f"Unsupported encoding {encoding!r}. Supported: 'utf-8', 'base64'.",
            )
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            return self._err("get_evidence", GatewayErrorCode.INVALID_INPUT, "artifact_id must be a non-empty string.")
        if any(tok in artifact_id for tok in _UNSAFE_ARTIFACT_CHARS):
            return self._err(
                "get_evidence",
                GatewayErrorCode.PATH_TRAVERSAL_REJECTED,
                f"Rejected unsafe artifact_id containing path traversal or separator characters: {artifact_id!r}",
            )

        try:
            rid = UUID(run_id)
        except ValueError:
            return self._err("get_evidence", GatewayErrorCode.INVALID_INPUT, f"Invalid UUID: {run_id!r}")

        artifacts: Dict[str, Path] = {}
        base_dir: Optional[Path] = None

        if run_kind == "verification":
            try:
                vrun = self.verification_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_evidence", GatewayErrorCode.NOT_FOUND, str(exc))
            if vrun.qualification_run_id is None:
                return self._err("get_evidence", GatewayErrorCode.EVIDENCE_NOT_FOUND, "No qualification evidence recorded for this verification run.")
            rid = vrun.qualification_run_id
            run_kind = "qualification"
        elif run_kind == "retest":
            try:
                rrun = self.verification_service.get_retest_run(rid)
            except ValueError as exc:
                return self._err("get_evidence", GatewayErrorCode.NOT_FOUND, str(exc))
            if rrun.qualification_run_id is None:
                return self._err("get_evidence", GatewayErrorCode.EVIDENCE_NOT_FOUND, "No qualification evidence recorded for this retest run.")
            rid = rrun.qualification_run_id
            run_kind = "qualification"

        if run_kind == "qualification":
            try:
                qrun = self.qualification_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_evidence", GatewayErrorCode.NOT_FOUND, str(exc))
            if not qrun.evidence_dir:
                return self._err("get_evidence", GatewayErrorCode.EVIDENCE_NOT_FOUND, "Qualification run has no evidence_dir.")
            base_dir = Path(qrun.evidence_dir)
            receipt_p = base_dir / "qualification_receipt.json"
            if receipt_p.is_file():
                artifacts["receipt"] = receipt_p
            for r in qrun.results:
                if (r.details or {}).get("cases_file"):
                    artifacts[f"cases:{r.requirement_id}"] = Path(r.details["cases_file"])
                if r.stdout_path:
                    artifacts[f"stdout:{r.requirement_id}"] = Path(r.stdout_path)
                if r.stderr_path:
                    artifacts[f"stderr:{r.requirement_id}"] = Path(r.stderr_path)
                if r.ulvo_meta_path:
                    artifacts[f"ulvo_meta:{r.requirement_id}"] = Path(r.ulvo_meta_path)
        elif run_kind == "l4":
            try:
                trun = self.testing_service.get_run(rid)
            except ValueError as exc:
                return self._err("get_evidence", GatewayErrorCode.NOT_FOUND, str(exc))
            if not trun.evidence_dir:
                return self._err("get_evidence", GatewayErrorCode.EVIDENCE_NOT_FOUND, "L4 run has no evidence_dir.")
            base_dir = Path(trun.evidence_dir)
            if trun.stdout_path:
                artifacts["l4_stdout"] = Path(trun.stdout_path)
            if trun.stderr_path:
                artifacts["l4_stderr"] = Path(trun.stderr_path)
            if trun.junit_xml_path:
                artifacts["l4_junit"] = Path(trun.junit_xml_path)
        else:
            return self._err("get_evidence", GatewayErrorCode.INVALID_INPUT, f"Unsupported run_kind: {run_kind!r}")

        assert base_dir is not None
        safe_artifacts = {
            aid: p for aid, p in artifacts.items() if p.is_file() and _is_within_dir(p, base_dir)
        }

        if artifact_id == "list":
            avail = []
            for aid, p in sorted(safe_artifacts.items()):
                try:
                    sz = p.stat().st_size
                except OSError:
                    continue
                avail.append({"artifact_id": aid, "size_bytes": sz})
            return self._ok(
                "get_evidence",
                {
                    "run_id": str(rid),
                    "run_kind": run_kind,
                    "available_artifacts": avail,
                },
                run_id=str(rid),
            )

        if artifact_id not in safe_artifacts:
            return self._err(
                "get_evidence",
                GatewayErrorCode.EVIDENCE_NOT_FOUND,
                f"Artifact {artifact_id!r} not found for {run_kind} run {rid}. Use artifact_id='list' to enumerate.",
                run_id=str(rid),
            )

        target_path = safe_artifacts[artifact_id]
        try:
            total_bytes = target_path.stat().st_size
            with open(target_path, "rb") as fh:
                if offset > 0:
                    fh.seek(offset)
                chunk = fh.read(max_bytes)
        except FileNotFoundError:
            return self._err(
                "get_evidence",
                GatewayErrorCode.EVIDENCE_NOT_FOUND,
                f"Artifact file disappeared before read: {artifact_id!r}",
                run_id=str(rid),
            )
        except OSError as exc:
            return self._err(
                "get_evidence",
                GatewayErrorCode.INTERNAL_ERROR,
                f"Failed to read artifact {artifact_id!r}: {exc}",
                run_id=str(rid),
            )

        truncated = (offset + len(chunk)) < total_bytes
        next_offset = (offset + len(chunk)) if truncated else None
        chunk_sha = hashlib.sha256(chunk).hexdigest()
        decoded_preview = chunk.decode("utf-8", errors="replace")

        payload: Dict[str, Any] = {
            "run_id": str(rid),
            "run_kind": run_kind,
            "artifact_id": artifact_id,
            "encoding": encoding,
            "offset": offset,
            "bytes_returned": len(chunk),
            "total_bytes": total_bytes,
            "truncated": truncated,
            "next_offset": next_offset,
            "chunk_sha256": chunk_sha,
        }
        if encoding == "base64":
            payload["lossless"] = True
            payload["content_base64"] = base64.b64encode(chunk).decode("ascii")
            payload["text_preview"] = decoded_preview
            hint = f"Pass offset={next_offset} with encoding='base64' to reconstruct remaining raw bytes." if truncated else None
        else:
            has_replacement = "\ufffd" in decoded_preview
            payload["lossless"] = False
            payload["content"] = decoded_preview
            payload["boundary_warning"] = has_replacement
            if has_replacement:
                hint = (
                    "Multibyte UTF-8 sequence split across chunk boundary or non-UTF-8 bytes present; "
                    "use encoding='base64' for lossless raw-byte reconstruction."
                )
            elif truncated:
                hint = f"Pass offset={next_offset} to continue reading."
            else:
                hint = None

        return self._ok(
            "get_evidence",
            payload,
            run_id=str(rid),
            omitted_fields=["remaining_bytes"] if truncated else [],
            retrieval_hint=hint,
        )

    # ------------------------------------------------------------------
    # 8. Historical Run Comparison (Qualification / Consolidated / L4)
    # ------------------------------------------------------------------

    def compare_runs(
        self,
        baseline_run_id: str,
        candidate_run_id: str,
        run_kind: str = "verification",
        detail: DetailLevel = DetailLevel.COMPACT,
    ) -> GatewayResponse:
        try:
            bid = UUID(baseline_run_id)
            cid = UUID(candidate_run_id)
        except ValueError as exc:
            return self._err("compare_runs", GatewayErrorCode.INVALID_INPUT, f"Invalid UUID: {exc}")

        if run_kind == "verification":
            try:
                comp = self.comparison_service.compare_consolidated_runs(bid, cid)
            except ValueError as exc:
                return self._err("compare_runs", GatewayErrorCode.NOT_FOUND, str(exc))
            if detail == DetailLevel.FULL:
                return self._ok("compare_runs", comp.model_dump(mode="json"), detail_level=detail)
            compact = {
                "baseline_run_id": str(comp.baseline_run_id),
                "candidate_run_id": str(comp.candidate_run_id),
                "comparability": comp.comparability.value,
                "overall_verdict_transition": comp.overall_verdict_transition,
                "qualification_verdict_transition": comp.qualification_verdict_transition,
                "l4_verdict_transition": comp.l4_verdict_transition,
                "newly_failed_requirements": comp.newly_failed_requirements,
                "repaired_requirements": comp.repaired_requirements,
                "newly_failed_l4_tests": comp.newly_failed_l4_tests,
                "repaired_l4_tests": comp.repaired_l4_tests,
                "blocked_or_incomparable_items": comp.blocked_or_incomparable_items,
                "finding_categories": sorted({f.category.value for f in comp.findings}),
            }
            if detail == DetailLevel.STANDARD:
                compact["findings"] = [f.model_dump(mode="json") for f in comp.findings]
                compact["changed_selected_suites"] = comp.changed_selected_suites
                compact["policy_changed"] = comp.policy_changed
                omitted = ["qualification_comparison.requirement_diffs", "l4_comparisons"]
            else:
                omitted = ["findings", "qualification_comparison.requirement_diffs", "l4_comparisons"]
            return self._ok(
                "compare_runs",
                compact,
                detail_level=detail,
                omitted_fields=omitted,
                retrieval_hint="Use detail=full for per-requirement transitions, messages, and full provenance findings.",
            )

        if run_kind == "qualification":
            try:
                qcomp = self.comparison_service.compare_qualification_runs(bid, cid)
            except ValueError as exc:
                return self._err("compare_runs", GatewayErrorCode.NOT_FOUND, str(exc))
            if detail == DetailLevel.FULL:
                return self._ok("compare_runs", qcomp.model_dump(mode="json"), detail_level=detail)
            compact = {
                "baseline_run_id": str(qcomp.baseline_run_id),
                "candidate_run_id": str(qcomp.candidate_run_id),
                "comparability": qcomp.comparability.value,
                "verdict_transition": f"{qcomp.baseline_verdict}->{qcomp.candidate_verdict}",
                "newly_failed": qcomp.newly_failed,
                "repaired": qcomp.repaired,
                "unchanged_failure": qcomp.unchanged_failure,
                "blocked_or_unsupported": qcomp.blocked_or_unsupported,
                "execution_errors": qcomp.execution_errors,
                "incomparable_requirement_ids": qcomp.incomparable_requirement_ids,
                "finding_categories": sorted({f.category.value for f in qcomp.findings}),
            }
            if detail == DetailLevel.STANDARD:
                compact["findings"] = [f.model_dump(mode="json") for f in qcomp.findings]
            return self._ok(
                "compare_runs",
                compact,
                detail_level=detail,
                omitted_fields=["requirement_diffs"] + (["findings"] if detail == DetailLevel.COMPACT else []),
                retrieval_hint="Use detail=full for complete per-requirement diffs and messages.",
            )

        if run_kind == "l4":
            try:
                l4comp = self.testing_service.compare_runs(bid, cid)
            except ValueError as exc:
                return self._err("compare_runs", GatewayErrorCode.NOT_FOUND, str(exc))
            return self._ok("compare_runs", l4comp.model_dump(mode="json"), detail_level=detail)

        return self._err("compare_runs", GatewayErrorCode.INVALID_INPUT, f"Unsupported run_kind: {run_kind!r}")

    # ------------------------------------------------------------------
    # 9. Targeted Retest Planning, Execution & Verification Status
    # ------------------------------------------------------------------

    def _format_retest_run(
        self, operation: str, rrun: Any, detail: DetailLevel
    ) -> GatewayResponse:
        if rrun.partial_verdict == PartialVerificationVerdict.TARGETED_PASSED_FULL_VERIFICATION_REQUIRED:
            next_hint = (
                "Targeted retest passed for selected scope only; full verification "
                "(resolve_verification_plan -> execute_approved_plan) is still required for product acceptance."
            )
        elif rrun.partial_verdict == PartialVerificationVerdict.TARGETED_FAILED:
            next_hint = f"Inspect failures via get_failures(run_id='{rrun.id}', run_kind='retest')."
        else:
            next_hint = "Inspect blocking issues or errors before re-running."

        if detail == DetailLevel.FULL:
            payload = rrun.model_dump(mode="json")
            payload["next_action_hint"] = next_hint
            omitted: List[str] = []
        else:
            payload = {
                "run_id": str(rrun.id),
                "retest_plan_id": rrun.retest_plan_id,
                "source_verification_run_id": str(rrun.source_verification_run_id) if rrun.source_verification_run_id else None,
                "partial_verdict": rrun.partial_verdict.value,
                "full_verification_required": rrun.full_verification_required,
                "tested_requirement_ids": rrun.tested_requirement_ids,
                "prerequisite_closure_ids": rrun.prerequisite_closure_ids,
                "untested_requirement_ids": rrun.untested_requirement_ids,
                "selected_suite_ids": rrun.selected_suite_ids,
                "qualification_run_id": str(rrun.qualification_run_id) if rrun.qualification_run_id else None,
                "l4_run_ids": rrun.l4_run_ids,
                "notes": rrun.notes,
                "next_action_hint": next_hint,
            }
            omitted = ["source_identity", "evidence_refs"]
        return self._ok(
            operation,
            payload,
            plan_id=rrun.retest_plan_id,
            run_id=str(rrun.id),
            detail_level=detail,
            omitted_fields=omitted,
            retrieval_hint=next_hint,
        )

    def resolve_retest_plan(
        self,
        project_id: str,
        source_run_id: Optional[str] = None,
        requirement_ids: Optional[List[str]] = None,
        suite_ids: Optional[List[str]] = None,
        failed_only: bool = True,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        seed: int = DEFAULT_SEED,
        detail: DetailLevel = DetailLevel.COMPACT,
    ) -> GatewayResponse:
        try:
            pid = UUID(project_id)
            src_uuid = UUID(source_run_id) if source_run_id else None
            s_uuids = [UUID(s) for s in suite_ids] if suite_ids is not None else None
            rplan = self.verification_service.resolve_retest_plan(
                pid,
                source_run_id=src_uuid,
                requirement_ids=requirement_ids,
                suite_ids=s_uuids,
                failed_only=failed_only,
                policy=policy,
                seed=seed,
            )
        except Exception as exc:
            code = GatewayErrorCode.NOT_FOUND if isinstance(exc, (ProjectNotFoundError, ValueError)) else GatewayErrorCode.INVALID_INPUT
            return self._err("resolve_retest_plan", code, str(exc))

        if detail == DetailLevel.FULL:
            res = rplan.model_dump(mode="json")
            omitted: List[str] = []
        else:
            res = {
                "retest_plan_id": rplan.retest_plan_id,
                "project_id": str(rplan.project_id),
                "source_verification_run_id": str(rplan.source_verification_run_id) if rplan.source_verification_run_id else None,
                "requested_requirement_ids": rplan.requested_requirement_ids,
                "prerequisite_closure_ids": rplan.prerequisite_closure_ids,
                "effective_requirement_ids": rplan.effective_requirement_ids,
                "untested_requirement_ids": rplan.untested_requirement_ids,
                "selected_suite_ids": [str(s.suite_id) for s in rplan.selected_suites],
                "ready_for_approval": len(rplan.blocking_issues) == 0,
                "blocking_issues": rplan.blocking_issues,
                "full_verification_still_required": True,
                "execution_scope": rplan.execution_scope,
            }
            omitted = ["classification_summary", "binding_summary", "selected_suites"]
        return self._ok(
            "resolve_retest_plan",
            res,
            plan_id=rplan.retest_plan_id,
            detail_level=detail,
            omitted_fields=omitted,
            retrieval_hint="Approve and pass retest_plan_id to execute_retest; note full verification remains required.",
        )

    def execute_retest(
        self,
        project_id: str,
        retest_plan_id: Optional[str],
        approved: bool = False,
        source_run_id: Optional[str] = None,
        requirement_ids: Optional[List[str]] = None,
        suite_ids: Optional[List[str]] = None,
        failed_only: bool = True,
        policy: VerificationPolicy = VerificationPolicy.QUALIFICATION_FIRST,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
        detail: DetailLevel = DetailLevel.COMPACT,
    ) -> GatewayResponse:
        if not approved:
            return self._err(
                "execute_retest",
                GatewayErrorCode.APPROVAL_REQUIRED,
                "Retest execution refused: explicit approved=true and exact retest_plan_id are required.",
                plan_id=retest_plan_id,
            )
        if not retest_plan_id:
            return self._err(
                "execute_retest",
                GatewayErrorCode.APPROVAL_REQUIRED,
                "Retest execution refused: missing required retest_plan_id.",
            )
        try:
            pid = UUID(project_id)
            src_uuid = UUID(source_run_id) if source_run_id else None
            s_uuids = [UUID(s) for s in suite_ids] if suite_ids is not None else None
            rplan = self.verification_service.resolve_retest_plan(
                pid,
                source_run_id=src_uuid,
                requirement_ids=requirement_ids,
                suite_ids=s_uuids,
                failed_only=failed_only,
                policy=policy,
                seed=seed,
            )
        except Exception as exc:
            return self._err("execute_retest", GatewayErrorCode.NOT_FOUND, str(exc))

        if retest_plan_id != rplan.retest_plan_id:
            return self._err(
                "execute_retest",
                GatewayErrorCode.PLAN_MISMATCH,
                (
                    f"Retest plan mismatch: supplied retest_plan_id={retest_plan_id!r} does not match "
                    f"current retest_plan_id={rplan.retest_plan_id!r}."
                ),
                plan_id=rplan.retest_plan_id,
            )

        rrun = self.verification_service.execute_retest(
            pid,
            approved=True,
            expected_retest_plan_id=retest_plan_id,
            source_run_id=src_uuid,
            requirement_ids=requirement_ids,
            suite_ids=s_uuids,
            failed_only=failed_only,
            policy=policy,
            timeout_seconds=timeout_seconds,
            seed=seed,
        )
        return self._format_retest_run("execute_retest", rrun, detail)

    def get_verification_status(self, project_id: str) -> GatewayResponse:
        try:
            pid = UUID(project_id)
            proj = self.project_service.get_by_id(pid)
        except (ValueError, ProjectNotFoundError) as exc:
            return self._err("get_verification_status", GatewayErrorCode.NOT_FOUND, str(exc))

        current_src = capture_source_identity(proj.path.resolve())
        full_runs = self.verification_service.list_runs(project_id=pid)
        retest_runs = self.verification_service.list_retest_runs(project_id=pid)

        latest_full = full_runs[0] if full_runs else None
        latest_retest = retest_runs[0] if retest_runs else None

        retest_newer_than_full = (
            latest_retest is not None
            and (latest_full is None or latest_retest.started_at > latest_full.started_at)
        )
        full_matches_current_src = (
            latest_full is not None and source_identities_match(latest_full.source_identity, current_src)
        )
        product_accepted = (
            latest_full is not None
            and latest_full.overall_verdict == OverallVerificationVerdict.ACCEPTED
            and full_matches_current_src
            and not retest_newer_than_full
        )
        full_verification_required = not product_accepted

        if latest_full is None:
            next_hint = "No full verification run recorded. Run resolve_verification_plan -> execute_approved_plan."
        elif retest_newer_than_full:
            if latest_retest and latest_retest.partial_verdict == PartialVerificationVerdict.TARGETED_PASSED_FULL_VERIFICATION_REQUIRED:
                next_hint = (
                    "Latest activity is a passing targeted retest (partial scope only). "
                    "Run full verification (resolve_verification_plan -> execute_approved_plan) to verify full acceptance."
                )
            else:
                next_hint = (
                    f"Latest targeted retest did not pass ({latest_retest.partial_verdict.value if latest_retest else 'unknown'}). "
                    "Inspect failures via get_failures(run_kind='retest') before retesting."
                )
        elif latest_full.overall_verdict != OverallVerificationVerdict.ACCEPTED:
            next_hint = (
                f"Latest full verification ended with '{latest_full.overall_verdict.value}'. "
                f"Inspect failures via get_failures(run_id='{latest_full.id}') and resolve a targeted retest after repair."
            )
        elif not full_matches_current_src:
            next_hint = (
                "Current source state differs from latest accepted full verification. "
                "Re-run full verification before accepting current source."
            )
        else:
            next_hint = "Latest full verification is ACCEPTED and matches current source identity."

        return self._ok(
            "get_verification_status",
            {
                "project_id": str(proj.id),
                "project_name": proj.name,
                "product_accepted": product_accepted,
                "full_verification_required": full_verification_required,
                "current_source_identity": current_src,
                "latest_full_verification": (
                    {
                        "run_id": str(latest_full.id),
                        "overall_verdict": latest_full.overall_verdict.value,
                        "qualification_verdict": latest_full.qualification_verdict.value,
                        "l4_verdict": latest_full.l4_verdict.value,
                        "started_at": latest_full.started_at.isoformat(),
                        "matches_current_source": full_matches_current_src,
                    }
                    if latest_full
                    else None
                ),
                "latest_targeted_retest": (
                    {
                        "run_id": str(latest_retest.id),
                        "partial_verdict": latest_retest.partial_verdict.value,
                        "tested_count": len(latest_retest.tested_requirement_ids),
                        "untested_count": len(latest_retest.untested_requirement_ids),
                        "started_at": latest_retest.started_at.isoformat(),
                    }
                    if latest_retest
                    else None
                ),
                "full_run_count": len(full_runs),
                "retest_run_count": len(retest_runs),
                "next_action_hint": next_hint,
            },
            retrieval_hint=next_hint,
        )

    # ------------------------------------------------------------------
    # Reusable specialized test-pack authoring (Milestone 5)
    # ------------------------------------------------------------------
    def inspect_pack(self, pack_path: str) -> GatewayResponse:
        from ..catalog.packs import load_pack

        try:
            pack = load_pack(Path(pack_path))
        except Exception as exc:
            return self._err("inspect_pack", GatewayErrorCode.INVALID_INPUT, f"Failed to load pack: {exc}")
        return self._ok(
            "inspect_pack",
            {
                "pack_id": pack.pack_id,
                "version": pack.version,
                "title": pack.title,
                "description": pack.description,
                "domains": pack.domains,
                "categories": pack.categories,
                "requirement_ids": [r.id for r in pack.requirements],
                "profile_ids": [p.id for p in pack.profiles],
                "self_check_count": len(pack.self_checks),
            },
        )

    def validate_pack(self, pack_path: str, require_self_checks: bool = True) -> GatewayResponse:
        from ..catalog.packs import load_pack, validate_pack

        try:
            pack = load_pack(Path(pack_path))
        except Exception as exc:
            return self._err("validate_pack", GatewayErrorCode.INVALID_INPUT, f"Failed to load pack: {exc}")
        report = validate_pack(
            pack,
            base_catalog=self.qualification_service.catalog,
            require_self_checks=require_self_checks,
        )
        return self._ok("validate_pack", report.model_dump(mode="json"))

    def self_verify_pack(self, pack_path: str) -> GatewayResponse:
        from ..catalog.packs import load_pack, self_verify_pack

        try:
            pack = load_pack(Path(pack_path))
        except Exception as exc:
            return self._err("self_verify_pack", GatewayErrorCode.INVALID_INPUT, f"Failed to load pack: {exc}")
        report = self_verify_pack(pack)
        return self._ok("self_verify_pack", report.model_dump(mode="json"))

    def preview_pack(self, pack_path: str) -> GatewayResponse:
        from ..catalog.packs import load_pack, preview_pack_applicability

        try:
            pack = load_pack(Path(pack_path))
        except Exception as exc:
            return self._err("preview_pack", GatewayErrorCode.INVALID_INPUT, f"Failed to load pack: {exc}")
        products_meta: List[Dict[str, Any]] = []
        for proj in self.project_service.list_all():
            try:
                cls = self.qualification_service.get_classification(proj.id)
                products_meta.append(
                    {
                        "project_id": str(proj.id),
                        "name": proj.name,
                        "domains": cls.domains,
                        "categories": cls.categories,
                    }
                )
            except Exception:
                continue
        preview = preview_pack_applicability(pack, products_meta)
        return self._ok("preview_pack", preview)

    # ------------------------------------------------------------------
    # Independent AI-agent claim verification (Milestone 6)
    # ------------------------------------------------------------------
    def verify_agent_claim(
        self,
        project_id: str,
        claim_type: str,
        run_id: Optional[str] = None,
        baseline_run_id: Optional[str] = None,
        requirement_ids: Optional[List[str]] = None,
        agent_statement: str = "",
        check_source_freshness: bool = True,
    ) -> GatewayResponse:
        from ..models.claims import AgentClaimRequest, ClaimType
        from ..services.claim_verification_service import ClaimVerificationService

        try:
            ct = ClaimType(claim_type)
        except ValueError:
            return self._err(
                "verify_agent_claim",
                GatewayErrorCode.INVALID_INPUT,
                f"Unsupported claim_type: {claim_type!r}. Valid: {[c.value for c in ClaimType]}",
            )
        svc = ClaimVerificationService(
            project_service=self.project_service,
            qualification_service=self.qualification_service,
            verification_service=self.verification_service,
        )
        res = svc.verify_claim(
            AgentClaimRequest(
                project_id=project_id,
                claim_type=ct,
                run_id=run_id,
                baseline_run_id=baseline_run_id,
                requirement_ids=list(requirement_ids or []),
                agent_statement=agent_statement,
                check_source_freshness=check_source_freshness,
            )
        )
        return self._ok("verify_agent_claim", res.model_dump(mode="json"))

    # ------------------------------------------------------------------
    # Evidence-backed universal product onboarding (Milestone 8)
    # ------------------------------------------------------------------
    def suggest_onboarding(self, project_path: str) -> GatewayResponse:
        from ..discovery.onboarding import inspect_project_for_onboarding

        try:
            report = inspect_project_for_onboarding(Path(project_path))
        except Exception as exc:
            return self._err("suggest_onboarding", GatewayErrorCode.INVALID_INPUT, str(exc))
        return self._ok("suggest_onboarding", report.model_dump(mode="json"))

    # ------------------------------------------------------------------
    # Consolidated reporting & self-verifying receipt export (Milestone 9)
    # ------------------------------------------------------------------
    def generate_verification_report(self, run_id: str, fmt: str = "json") -> GatewayResponse:
        from ..services.reporting_service import ReportingService

        try:
            uid = UUID(run_id)
            svc = ReportingService(self.project_service, self.qualification_service, self.verification_service)
            rep = svc.build_consolidated_report(uid)
            if fmt == "json":
                return self._ok("generate_verification_report", rep, run_id=run_id)
            if fmt == "markdown":
                return self._ok("generate_verification_report", {"format": "markdown", "content": svc.render_markdown(rep)}, run_id=run_id)
            if fmt == "html":
                return self._ok("generate_verification_report", {"format": "html", "content": svc.render_html(rep)}, run_id=run_id)
            return self._err("generate_verification_report", GatewayErrorCode.INVALID_INPUT, f"Unsupported format: {fmt!r}")
        except Exception as exc:
            return self._err("generate_verification_report", GatewayErrorCode.INVALID_INPUT, str(exc))

    def export_receipt_bundle(self, run_id: str, output_zip: str) -> GatewayResponse:
        from ..services.reporting_service import ReportingService

        try:
            uid = UUID(run_id)
            svc = ReportingService(self.project_service, self.qualification_service, self.verification_service)
            info = svc.export_receipt_bundle(uid, Path(output_zip))
            return self._ok("export_receipt_bundle", info, run_id=run_id)
        except Exception as exc:
            return self._err("export_receipt_bundle", GatewayErrorCode.INVALID_INPUT, str(exc))

    # ------------------------------------------------------------------
    # Universal Testing Workbench (Phases 4-15)
    # ------------------------------------------------------------------
    def _workbench(self):
        from ..workbench.service import WorkbenchService

        return WorkbenchService(self.db)

    def discover_architecture(self, project_id: str) -> GatewayResponse:
        try:
            rev = self._workbench().discover_architecture(project_id)
            return self._ok("discover_architecture", rev.model_dump(mode="json"))
        except Exception as exc:
            return self._err("discover_architecture", GatewayErrorCode.INVALID_INPUT, str(exc))

    def get_architecture(self, project_id: str) -> GatewayResponse:
        try:
            rev = self._workbench().get_latest_architecture(project_id)
            if rev is None:
                return self._err(
                    "get_architecture",
                    GatewayErrorCode.NOT_FOUND,
                    f"No architecture revision persisted for project {project_id!r}.",
                )
            return self._ok("get_architecture", rev.model_dump(mode="json"))
        except Exception as exc:
            return self._err("get_architecture", GatewayErrorCode.INVALID_INPUT, str(exc))

    def create_module(
        self,
        project_id: str,
        *,
        id: str,
        name: str,
        kind: str = "service",
        description: str = "",
        source_bindings: Optional[List[str]] = None,
        domains: Optional[List[str]] = None,
        dependencies: Optional[List[str]] = None,
    ) -> GatewayResponse:
        from ..workbench.models import MappingOrigin, ModuleKind, ModuleNode

        try:
            node = ModuleNode(
                id=id,
                name=name,
                kind=ModuleKind(kind),
                description=description,
                source_bindings=list(source_bindings or []),
                domains=list(domains or []),
                dependencies=list(dependencies or []),
                origin=MappingOrigin.MANUAL,
                user_locked=True,
            )
            rev = self._workbench().create_module(project_id, node)
            return self._ok("create_module", rev.model_dump(mode="json"))
        except Exception as exc:
            return self._err("create_module", GatewayErrorCode.INVALID_INPUT, str(exc))

    def create_custom_test(
        self,
        project_id: str,
        *,
        name: str,
        description: str = "",
        test_type: str = "agent_proposed",
        target_scope: str = "module",
        module_ids: Optional[List[str]] = None,
        command_or_script: Optional[str] = None,
        expected_observations: Optional[Dict[str, Any]] = None,
        evaluation_method: str = "independent_evaluator",
    ) -> GatewayResponse:
        from ..workbench.models import CustomTestSpec, CustomTestType

        try:
            spec = CustomTestSpec(
                project_id=project_id,
                name=name,
                description=description,
                test_type=CustomTestType(test_type),
                target_scope=target_scope,
                module_ids=list(module_ids or []),
                command_or_script=command_or_script,
                expected_observations=dict(expected_observations or {"exit_code": 0}),
                evaluation_method=evaluation_method,
            )
            created = self._workbench().create_custom_test(spec)
            return self._ok("create_custom_test", created.model_dump(mode="json"))
        except Exception as exc:
            return self._err("create_custom_test", GatewayErrorCode.INVALID_INPUT, str(exc))

    def validate_custom_test(self, test_id: str) -> GatewayResponse:
        try:
            report = self._workbench().validate_custom_test(test_id)
            return self._ok("validate_custom_test", report.model_dump(mode="json"))
        except Exception as exc:
            return self._err("validate_custom_test", GatewayErrorCode.INVALID_INPUT, str(exc))

    def approve_custom_test(self, test_id: str, *, approved_by: str) -> GatewayResponse:
        try:
            spec = self._workbench().approve_custom_test(test_id, approved_by=approved_by)
            return self._ok("approve_custom_test", spec.model_dump(mode="json"))
        except Exception as exc:
            return self._err("approve_custom_test", GatewayErrorCode.APPROVAL_REQUIRED, str(exc))

    def resolve_scoped_plan(
        self,
        project_id: str,
        scope_kind: str,
        *,
        module_ids: Optional[List[str]] = None,
        requirement_ids: Optional[List[str]] = None,
        test_ids: Optional[List[str]] = None,
    ) -> GatewayResponse:
        from ..workbench.models import normalize_scope_kind

        try:
            proposal = self._workbench().resolve_scoped_plan(
                project_id,
                normalize_scope_kind(scope_kind),
                module_ids=list(module_ids or []),
                requirement_ids=list(requirement_ids or []),
                test_ids=list(test_ids or []),
            )
            return self._ok("resolve_scoped_plan", proposal.model_dump(mode="json"))
        except Exception as exc:
            return self._err("resolve_scoped_plan", GatewayErrorCode.INVALID_INPUT, str(exc))

    def get_automation_policy(self, project_id: str) -> GatewayResponse:
        try:
            pol = self._workbench().get_automation_policy(project_id)
            return self._ok("get_automation_policy", pol.model_dump(mode="json"))
        except Exception as exc:
            return self._err("get_automation_policy", GatewayErrorCode.INVALID_INPUT, str(exc))

    def set_automation_policy(
        self,
        project_id: str,
        preset: str,
        *,
        overrides: Optional[Dict[str, bool]] = None,
        preapproved_scope_kinds: Optional[List[str]] = None,
    ) -> GatewayResponse:
        from ..workbench.models import AutomationPreset, ScopeKind

        try:
            pol = self._workbench().set_automation_policy(
                project_id,
                AutomationPreset(preset),
                overrides=overrides,
                preapproved_scope_kinds=[ScopeKind(s) for s in (preapproved_scope_kinds or [])],
            )
            return self._ok("set_automation_policy", pol.model_dump(mode="json"))
        except PermissionError as exc:
            return self._err("set_automation_policy", GatewayErrorCode.EXECUTION_BLOCKED, str(exc))
        except Exception as exc:
            return self._err("set_automation_policy", GatewayErrorCode.INVALID_INPUT, str(exc))

    def generate_improvement_backlog(self, project_id: str) -> GatewayResponse:
        try:
            items = self._workbench().generate_improvement_backlog(project_id)
            return self._ok(
                "generate_improvement_backlog",
                {"project_id": project_id, "items": [i.model_dump(mode="json") for i in items]},
            )
        except Exception as exc:
            return self._err("generate_improvement_backlog", GatewayErrorCode.INVALID_INPUT, str(exc))

    def execute_custom_test(
        self,
        project_id: str,
        test_id: str,
        *,
        timeout_seconds: int = 60,
        automatic: bool = False,
        explicit_authorization: bool = False,
    ) -> GatewayResponse:
        try:
            res = self._workbench().execute_custom_test(
                project_id,
                test_id,
                timeout_seconds=timeout_seconds,
                automatic=automatic,
                explicit_authorization=explicit_authorization,
            )
            if res.get("verdict") == "BLOCKED":
                return self._err("execute_custom_test", GatewayErrorCode.EXECUTION_BLOCKED, str(res.get("reason", "Blocked")), res)
            return self._ok("execute_custom_test", res)
        except Exception as exc:
            return self._err("execute_custom_test", GatewayErrorCode.INVALID_INPUT, str(exc))

    def execute_scoped_plan(
        self,
        project_id: str,
        scope_kind: str,
        *,
        module_ids: Optional[List[str]] = None,
        test_ids: Optional[List[str]] = None,
        timeout_seconds: int = 60,
        approved_plan_hash: Optional[str] = None,
        automatic: bool = False,
        explicit_authorization: bool = False,
    ) -> GatewayResponse:
        from ..workbench.models import normalize_scope_kind

        try:
            res = self._workbench().execute_scoped_plan(
                project_id,
                normalize_scope_kind(scope_kind),
                module_ids=module_ids or [],
                test_ids=test_ids or [],
                timeout_seconds=timeout_seconds,
                approved_plan_hash=approved_plan_hash,
                automatic=automatic,
                explicit_authorization=explicit_authorization,
            )
            if res.get("overall_verdict") == "BLOCKED":
                return self._err("execute_scoped_plan", GatewayErrorCode.EXECUTION_BLOCKED, str(res.get("reason", "Blocked")), res)
            return self._ok("execute_scoped_plan", res)
        except Exception as exc:
            return self._err("execute_scoped_plan", GatewayErrorCode.INVALID_INPUT, str(exc))

    def get_workbench_run(self, run_id: str) -> GatewayResponse:
        try:
            rec = self._workbench().get_workbench_run(run_id)
            if rec is None:
                return self._err("get_workbench_run", GatewayErrorCode.NOT_FOUND, f"Workbench run not found: {run_id}")
            return self._ok("get_workbench_run", rec)
        except Exception as exc:
            return self._err("get_workbench_run", GatewayErrorCode.INVALID_INPUT, str(exc))

    def list_workbench_runs(self, project_id: str, *, limit: int = 50) -> GatewayResponse:
        try:
            items = self._workbench().list_workbench_runs(project_id, limit=limit)
            return self._ok("list_workbench_runs", {"project_id": project_id, "runs": items})
        except Exception as exc:
            return self._err("list_workbench_runs", GatewayErrorCode.INVALID_INPUT, str(exc))

    def compare_workbench_runs(self, run_id_a: str, run_id_b: str) -> GatewayResponse:
        try:
            diff = self._workbench().compare_workbench_runs(run_id_a, run_id_b)
            return self._ok("compare_workbench_runs", diff)
        except Exception as exc:
            return self._err("compare_workbench_runs", GatewayErrorCode.INVALID_INPUT, str(exc))

    def _dogfood(self):
        from ..dogfood.service import DogfoodService
        return DogfoodService(self.db)

    def dogfood_capabilities(self) -> GatewayResponse:
        return self._ok("dogfood_capabilities", self._dogfood().capabilities())

    def dogfood_providers(self) -> GatewayResponse:
        return self._ok("dogfood_providers", {"providers": self._dogfood().list_providers()})

    def dogfood_validate_scenario(self, scenario: Dict[str, Any]) -> GatewayResponse:
        res = self._dogfood().validate_scenario_data(scenario)
        return self._ok("dogfood_validate_scenario", res.model_dump(mode="json"))

    def dogfood_register_scenario(self, scenario: Dict[str, Any]) -> GatewayResponse:
        try:
            rec = self._dogfood().register_scenario(scenario)
            return self._ok("dogfood_register_scenario", rec)
        except Exception as exc:
            return self._err("dogfood_register_scenario", GatewayErrorCode.INVALID_INPUT, str(exc))

    def dogfood_list_scenarios(self, project_id: Optional[str] = None, target_product: Optional[str] = None) -> GatewayResponse:
        items = self._dogfood().list_scenarios(project_id=project_id, target_product=target_product)
        return self._ok("dogfood_list_scenarios", {"scenarios": items, "count": len(items)})

    def dogfood_show_scenario(self, scenario_id: str) -> GatewayResponse:
        rec = self._dogfood().get_scenario(scenario_id)
        if not rec:
            return self._err("dogfood_show_scenario", GatewayErrorCode.NOT_FOUND, f"Scenario not found: {scenario_id}")
        return self._ok("dogfood_show_scenario", rec)

    def dogfood_approve_scenario(self, scenario_id: str, *, approved_by: str, notes: str = "") -> GatewayResponse:
        try:
            apr = self._dogfood().approve_scenario(scenario_id, approved_by=approved_by, notes=notes)
            return self._ok("dogfood_approve_scenario", apr.model_dump(mode="json"))
        except Exception as exc:
            return self._err("dogfood_approve_scenario", GatewayErrorCode.INVALID_INPUT, str(exc))

    def dogfood_run_scenario(self, scenario_id: str, *, disposable_base: Optional[str] = None) -> GatewayResponse:
        try:
            dbase = Path(disposable_base) if disposable_base else None
            run = self._dogfood().run_scenario(scenario_id, disposable_base=dbase)
            return self._ok("dogfood_run_scenario", run.model_dump(mode="json"))
        except Exception as exc:
            return self._err("dogfood_run_scenario", GatewayErrorCode.INVALID_INPUT, str(exc))

    def dogfood_cancel_run(self, run_id: str) -> GatewayResponse:
        return self._ok("dogfood_cancel_run", self._dogfood().cancel_run(run_id))

    def dogfood_list_runs(self, scenario_id: Optional[str] = None, project_id: Optional[str] = None, limit: int = 50) -> GatewayResponse:
        runs = self._dogfood().list_runs(scenario_id=scenario_id, project_id=project_id, limit=limit)
        return self._ok("dogfood_list_runs", {"runs": runs, "count": len(runs)})

    def dogfood_show_run(self, run_id: str) -> GatewayResponse:
        run = self._dogfood().get_run(run_id)
        if not run:
            return self._err("dogfood_show_run", GatewayErrorCode.NOT_FOUND, f"Run not found: {run_id}")
        return self._ok("dogfood_show_run", run.model_dump(mode="json"))

    def dogfood_get_evidence(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("dogfood_get_evidence", self._dogfood().get_evidence(run_id))
        except Exception as exc:
            return self._err("dogfood_get_evidence", GatewayErrorCode.NOT_FOUND, str(exc))

    def dogfood_compare_runs(self, run_id_a: str, run_id_b: str) -> GatewayResponse:
        try:
            cmp = self._dogfood().compare_runs(run_id_a, run_id_b)
            return self._ok("dogfood_compare_runs", cmp.model_dump(mode="json"))
        except Exception as exc:
            return self._err("dogfood_compare_runs", GatewayErrorCode.INVALID_INPUT, str(exc))

    def dogfood_get_timeline(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("dogfood_get_timeline", self._dogfood().get_timeline(run_id))
        except Exception as exc:
            return self._err("dogfood_get_timeline", GatewayErrorCode.NOT_FOUND, str(exc))

    def dogfood_audit_run(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("dogfood_audit_run", self._dogfood().audit_run(run_id))
        except Exception as exc:
            return self._err("dogfood_audit_run", GatewayErrorCode.NOT_FOUND, str(exc))

    def dogfood_run_status(self, run_id: str) -> GatewayResponse:
        st = self._dogfood().get_run_status(run_id)
        if st is None:
            return self._err("dogfood_run_status", GatewayErrorCode.NOT_FOUND, f"Run lifecycle not found: {run_id}")
        return self._ok("dogfood_run_status", st)

    def dogfood_list_active_runs(self) -> GatewayResponse:
        items = self._dogfood().list_active_runs()
        return self._ok("dogfood_list_active_runs", {"active_runs": items, "count": len(items)})

    def dogfood_reattach_run(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("dogfood_reattach_run", self._dogfood().reattach_run(run_id))
        except Exception as exc:
            return self._err("dogfood_reattach_run", GatewayErrorCode.NOT_FOUND, str(exc))

    def dogfood_reconcile_run(self, run_id: str) -> GatewayResponse:
        return self._ok("dogfood_reconcile_run", self._dogfood().reconcile_run(run_id))



    def get_telemetry_status(self) -> GatewayResponse:
        from ..telemetry import telemetry_status
        return self._ok("get_telemetry_status", telemetry_status())

    def export_diagnostic_bundle_preview(self) -> GatewayResponse:
        from .. import __version__
        from ..telemetry import export_manual_bundle
        return self._ok("export_diagnostic_bundle_preview", export_manual_bundle(__version__))

    def release_validate_profile(self, profile: Dict[str, Any]) -> GatewayResponse:
        from ..release_qualification import validate_release_profile
        parsed, report = validate_release_profile(dict(profile))
        data = dict(report)
        if parsed is not None:
            data["profile"] = parsed.model_dump(mode="json")
        return self._ok("release_validate_profile", data)

    def release_inspect_workflows(self, repo_root: str) -> GatewayResponse:
        from pathlib import Path as _Path
        from ..release_qualification import inspect_repository_workflows
        root = _Path(repo_root)
        if not root.exists():
            return self._err("release_inspect_workflows", GatewayErrorCode.NOT_FOUND, f"Repository root not found: {repo_root}")
        return self._ok("release_inspect_workflows", inspect_repository_workflows(root))

    def _release_qual(self):
        from ..release_qualification import ReleasePipelineService
        return ReleasePipelineService(self.db)

    def release_resolve_plan(
        self,
        profile: Dict[str, Any],
        *,
        working_dir: str,
        target_revision: Optional[str] = None,
        execution_environment: Optional[str] = None,
        stage_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> GatewayResponse:
        plan, report = self._release_qual().resolve_and_save_plan(
            dict(profile),
            working_dir=working_dir,
            target_revision=target_revision,
            execution_environment=execution_environment,
            stage_overrides=stage_overrides,
        )
        data = dict(report)
        if plan is not None:
            data["plan"] = plan.model_dump(mode="json")
        if not report.get("valid"):
            return self._err("release_resolve_plan", GatewayErrorCode.INVALID_INPUT, str(report.get("issues")))
        return self._ok("release_resolve_plan", data)

    def release_show_plan(self, plan_id: str) -> GatewayResponse:
        plan = self._release_qual().get_plan(plan_id)
        if plan is None:
            return self._err("release_show_plan", GatewayErrorCode.NOT_FOUND, f"Plan not found: {plan_id}")
        return self._ok("release_show_plan", plan.model_dump(mode="json"))

    def release_preflight_plan(self, plan_id: str) -> GatewayResponse:
        return self._ok("release_preflight_plan", self._release_qual().preflight_plan(plan_id))

    def release_approve_plan(self, plan_id: str, *, approved_by: str, notes: str = "") -> GatewayResponse:
        try:
            rec = self._release_qual().approve_plan(plan_id, approved_by=approved_by, notes=notes)
            return self._ok("release_approve_plan", rec)
        except Exception as exc:
            return self._err("release_approve_plan", GatewayErrorCode.INVALID_INPUT, str(exc))

    def release_run_plan(self, plan_id: str) -> GatewayResponse:
        try:
            res = self._release_qual().execute_plan(plan_id)
            return self._ok("release_run_plan", res)
        except PermissionError as exc:
            code = GatewayErrorCode.PLAN_MISMATCH if "plan_hash_changed" in str(exc) else GatewayErrorCode.APPROVAL_REQUIRED
            return self._err("release_run_plan", code, str(exc))
        except Exception as exc:
            return self._err("release_run_plan", GatewayErrorCode.INVALID_INPUT, str(exc))

    def release_run_status(self, run_id: str) -> GatewayResponse:
        run = self._release_qual().store.get_run(run_id)
        if run is None:
            return self._err("release_run_status", GatewayErrorCode.NOT_FOUND, f"Run not found: {run_id}")
        return self._ok("release_run_status", run)

    def release_list_active_runs(self) -> GatewayResponse:
        items = self._release_qual().store.list_active_runs()
        return self._ok("release_list_active_runs", {"active_runs": items, "count": len(items)})

    def release_cancel_run(self, run_id: str) -> GatewayResponse:
        return self._ok("release_cancel_run", self._release_qual().cancel_run(run_id))

    def release_reattach_run(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("release_reattach_run", self._release_qual().store.reattach_run(run_id))
        except Exception as exc:
            return self._err("release_reattach_run", GatewayErrorCode.NOT_FOUND, str(exc))

    def release_reconcile_run(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("release_reconcile_run", self._release_qual().store.reconcile_run(run_id))
        except Exception as exc:
            return self._err("release_reconcile_run", GatewayErrorCode.NOT_FOUND, str(exc))

    def release_get_timeline(self, run_id: str) -> GatewayResponse:
        return self._ok("release_get_timeline", {"run_id": run_id, "events": self._release_qual().store.get_timeline(run_id)})

    def release_audit_run(self, run_id: str) -> GatewayResponse:
        try:
            return self._ok("release_audit_run", self._release_qual().audit_run(run_id))
        except Exception as exc:
            return self._err("release_audit_run", GatewayErrorCode.NOT_FOUND, str(exc))

    def release_export_evidence(self, run_id: str, output_zip: str) -> GatewayResponse:
        from pathlib import Path as _Path
        try:
            return self._ok("release_export_evidence", self._release_qual().export_evidence(run_id, _Path(output_zip)))
        except Exception as exc:
            return self._err("release_export_evidence", GatewayErrorCode.INVALID_INPUT, str(exc))
