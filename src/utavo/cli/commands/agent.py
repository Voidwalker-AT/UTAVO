"""Structured AI-agent CLI transport (`utavo agent`) over UTAVO Agent Gateway (UAG).

Every command emits clean, uncorrupted JSON matching `GatewayResponse` to stdout
and uses predictable exit codes (0 for ok=True, 1 for structured failure).
"""

from typing import List, Optional

import typer

from ...execution.constants import DEFAULT_SEED
from ...gateway.contracts import DetailLevel, GatewayResponse
from ...gateway.service import AgentGateway
from ...models.verification import VerificationPolicy
from ...persistence.database import Database

agent_app = typer.Typer(
    name="agent",
    help="AI-native structured JSON gateway for capability discovery, planning, approved execution, and bounded evidence retrieval",
    no_args_is_help=True,
)


def _gw(ctx: typer.Context) -> AgentGateway:
    db: Database = ctx.obj["db"]
    return AgentGateway(db)


def _emit(resp: GatewayResponse) -> None:
    import json as _json

    typer.echo(_json.dumps(resp.model_dump(mode="json"), indent=2, ensure_ascii=True))
    if not resp.ok:
        raise typer.Exit(1)


@agent_app.command("capabilities")
def cmd_capabilities(ctx: typer.Context) -> None:
    """Discover supported UAG protocol versions, operations, profiles, and approval rules."""
    _emit(_gw(ctx).discover_capabilities())


@agent_app.command("find-project")
def cmd_find_project(
    ctx: typer.Context,
    query: Optional[str] = typer.Option(None, "--query", "-q", help="Name or path substring"),
    path: Optional[str] = typer.Option(None, "--path", help="Exact project directory path"),
    limit: int = typer.Option(25, "--limit", help="Maximum projects to return"),
) -> None:
    """Find registered UTAVO projects."""
    _emit(_gw(ctx).find_project(query=query, path=path, limit=limit))


@agent_app.command("inspect-project")
def cmd_inspect_project(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail", help="compact|standard|full"),
) -> None:
    """Inspect a registered project's classification, suites, and recent runs."""
    _emit(_gw(ctx).inspect_project(project_id, detail=detail))


@agent_app.command("search-catalog")
def cmd_search_catalog(
    ctx: typer.Context,
    domain: Optional[str] = typer.Option(None, "--domain", help="Filter by domain"),
    category: Optional[str] = typer.Option(None, "--category", help="Filter by category"),
    level: Optional[str] = typer.Option(None, "--level", help="Filter by level (L0-L3)"),
    query: Optional[str] = typer.Option(None, "--query", "-q", help="Keyword filter"),
    limit: int = typer.Option(50, "--limit", help="Maximum requirements to return"),
) -> None:
    """Search central qualification profiles and requirements."""
    _emit(
        _gw(ctx).search_catalog(
            domain=domain, category=category, level=level, query=query, limit=limit
        )
    )


@agent_app.command("plan")
def cmd_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    suite_id: Optional[List[str]] = typer.Option(None, "--suite-id", help="Specific L4 suite UUID (repeatable)"),
    policy: VerificationPolicy = typer.Option(VerificationPolicy.QUALIFICATION_FIRST, "--policy"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Resolve an approval-bound consolidated verification plan."""
    _emit(
        _gw(ctx).resolve_verification_plan(
            project_id, suite_ids=suite_id, policy=policy, seed=seed, detail=detail
        )
    )


@agent_app.command("inspect-plan")
def cmd_inspect_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    suite_id: Optional[List[str]] = typer.Option(None, "--suite-id", help="Specific L4 suite UUID (repeatable)"),
    policy: VerificationPolicy = typer.Option(VerificationPolicy.QUALIFICATION_FIRST, "--policy"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed"),
) -> None:
    """Inspect approval requirements and blocking issues for a consolidated plan."""
    _emit(_gw(ctx).inspect_plan(project_id, suite_ids=suite_id, policy=policy, seed=seed))


@agent_app.command("execute")
def cmd_execute(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    plan_id: Optional[str] = typer.Option(None, "--plan-id", help="Exact consolidated_plan_id"),
    approve: bool = typer.Option(False, "--approve", help="Explicitly approve execution"),
    suite_id: Optional[List[str]] = typer.Option(None, "--suite-id", help="Specific L4 suite UUID (repeatable)"),
    policy: VerificationPolicy = typer.Option(VerificationPolicy.QUALIFICATION_FIRST, "--policy"),
    timeout: float = typer.Option(30.0, "--timeout"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Execute an explicitly approved consolidated verification plan."""
    _emit(
        _gw(ctx).execute_approved_plan(
            project_id,
            plan_id=plan_id,
            approved=approve,
            suite_ids=suite_id,
            policy=policy,
            timeout_seconds=timeout,
            seed=seed,
            detail=detail,
        )
    )


@agent_app.command("get-run")
def cmd_get_run(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Persisted run UUID"),
    run_kind: str = typer.Option("verification", "--run-kind", help="verification|qualification|l4|retest"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Retrieve a persisted verification, qualification, L4, or retest run."""
    _emit(_gw(ctx).get_run(run_id, run_kind=run_kind, detail=detail))


@agent_app.command("get-failures")
def cmd_get_failures(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Persisted run UUID"),
    run_kind: str = typer.Option("verification", "--run-kind", help="verification|qualification|l4|retest"),
    offset: int = typer.Option(0, "--offset", help="Pagination offset (>= 0)"),
    limit: int = typer.Option(50, "--limit", help="Page size in [1, 200]"),
) -> None:
    """Deterministically retrieve classified failed/blocked requirements and L4 failures with pagination."""
    _emit(_gw(ctx).get_failures(run_id, run_kind=run_kind, offset=offset, limit=limit))


@agent_app.command("get-evidence")
def cmd_get_evidence(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Persisted run UUID"),
    artifact_id: str = typer.Option("list", "--artifact-id", help="Artifact ID or 'list'"),
    run_kind: str = typer.Option("qualification", "--run-kind", help="qualification|l4|verification|retest"),
    offset: int = typer.Option(0, "--offset"),
    max_bytes: int = typer.Option(4096, "--max-bytes"),
    encoding: str = typer.Option("utf-8", "--encoding", help="utf-8|base64 (base64 for lossless raw bytes)"),
) -> None:
    """Safely retrieve bounded evidence excerpts via seek/read or list valid artifacts for a run."""
    _emit(
        _gw(ctx).get_evidence(
            run_id,
            artifact_id=artifact_id,
            run_kind=run_kind,
            offset=offset,
            max_bytes=max_bytes,
            encoding=encoding,
        )
    )


@agent_app.command("compare-runs")
def cmd_compare_runs(
    ctx: typer.Context,
    baseline_run_id: str = typer.Argument(..., help="Baseline run UUID"),
    candidate_run_id: str = typer.Argument(..., help="Candidate run UUID"),
    run_kind: str = typer.Option("verification", "--run-kind", help="verification|qualification|l4"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Compare two historical verification, qualification, or L4 runs with comparability checks."""
    _emit(
        _gw(ctx).compare_runs(
            baseline_run_id, candidate_run_id, run_kind=run_kind, detail=detail
        )
    )


@agent_app.command("retest-plan")
def cmd_retest_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    source_run_id: Optional[str] = typer.Option(None, "--source-run-id", help="Source verification run UUID"),
    requirement_id: Optional[List[str]] = typer.Option(None, "--requirement-id", help="Explicit requirement ID (repeatable)"),
    suite_id: Optional[List[str]] = typer.Option(None, "--suite-id", help="Explicit L4 suite UUID (repeatable)"),
    failed_only: bool = typer.Option(True, "--failed-only/--all-selected"),
    policy: VerificationPolicy = typer.Option(VerificationPolicy.QUALIFICATION_FIRST, "--policy"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Resolve an approval-bound targeted retest plan with mandatory prerequisite closure."""
    _emit(
        _gw(ctx).resolve_retest_plan(
            project_id,
            source_run_id=source_run_id,
            requirement_ids=requirement_id,
            suite_ids=suite_id,
            failed_only=failed_only,
            policy=policy,
            seed=seed,
            detail=detail,
        )
    )


@agent_app.command("retest-execute")
def cmd_retest_execute(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    retest_plan_id: Optional[str] = typer.Option(None, "--retest-plan-id", help="Exact retest_plan_id"),
    approve: bool = typer.Option(False, "--approve", help="Explicitly approve targeted retest execution"),
    source_run_id: Optional[str] = typer.Option(None, "--source-run-id", help="Source verification run UUID"),
    requirement_id: Optional[List[str]] = typer.Option(None, "--requirement-id", help="Explicit requirement ID (repeatable)"),
    suite_id: Optional[List[str]] = typer.Option(None, "--suite-id", help="Explicit L4 suite UUID (repeatable)"),
    failed_only: bool = typer.Option(True, "--failed-only/--all-selected"),
    policy: VerificationPolicy = typer.Option(VerificationPolicy.QUALIFICATION_FIRST, "--policy"),
    timeout: float = typer.Option(30.0, "--timeout"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed"),
    detail: DetailLevel = typer.Option(DetailLevel.COMPACT, "--detail"),
) -> None:
    """Execute an explicitly approved targeted retest (partial verdict only; never full acceptance)."""
    _emit(
        _gw(ctx).execute_retest(
            project_id,
            retest_plan_id=retest_plan_id,
            approved=approve,
            source_run_id=source_run_id,
            requirement_ids=requirement_id,
            suite_ids=suite_id,
            failed_only=failed_only,
            policy=policy,
            timeout_seconds=timeout,
            seed=seed,
            detail=detail,
        )
    )


@agent_app.command("status")
def cmd_status(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
) -> None:
    """Inspect latest full verification vs latest targeted retest and deterministic next-action hint."""
    _emit(_gw(ctx).get_verification_status(project_id))
