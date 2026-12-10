"""CLI commands for consolidated product verification (`utavo verify`)."""

import json
from typing import List, Optional
from uuid import UUID

import typer

from ...execution.constants import DEFAULT_SEED
from ...models.verification import OverallVerificationVerdict, VerificationPolicy
from ...persistence.database import Database
from ...services.verification_service import VerificationService

verify_app = typer.Typer(
    name="verify",
    help="Consolidated product verification combining centralized qualification and L4 project suites",
    no_args_is_help=True,
)


def _get_service(ctx: typer.Context) -> VerificationService:
    db: Database = ctx.obj["db"]
    return VerificationService(db)


def _parse_suite_ids(raw_ids: Optional[List[str]]) -> Optional[List[UUID]]:
    if not raw_ids:
        return None
    return [UUID(s) for s in raw_ids]


@verify_app.command("plan")
def verify_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    suite_id: Optional[List[str]] = typer.Option(
        None, "--suite-id", help="Specific L4 suite UUID to include (repeatable; defaults to all project suites)"
    ),
    policy: VerificationPolicy = typer.Option(
        VerificationPolicy.QUALIFICATION_FIRST,
        "--policy",
        help="Verification execution policy (qualification_first or diagnostic_continue)",
    ),
    seed: int = typer.Option(DEFAULT_SEED, "--seed", help="Deterministic verification seed"),
    pack: Optional[List[str]] = typer.Option(
        None, "--pack", help="Path to an approved specialized qualification pack JSON (repeatable)"
    ),
    as_json: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Inspect the consolidated verification plan prior to approval."""
    svc = _get_service(ctx)
    try:
        plan = svc.resolve_consolidated_plan(
            UUID(project_id),
            suite_ids=_parse_suite_ids(suite_id),
            policy=policy,
            seed=seed,
            pack_paths=pack,
        )
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    if as_json:
        typer.echo(json.dumps(plan.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return

    typer.echo(f"Consolidated Plan ID: {plan.consolidated_plan_id}")
    typer.echo(f"Policy:               {plan.policy.value}")
    typer.echo(f"Profiles:             {', '.join(plan.qualification_plan.resolved_profile_ids)}")
    typer.echo(f"L4 Suites Selected:   {len(plan.selected_suites)}")
    if plan.blocking_issues:
        typer.echo("Blocking Issues:")
        for b in plan.blocking_issues:
            typer.echo(f"  - {b}")


@verify_app.command("run")
def verify_run(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    approve: bool = typer.Option(
        False, "--approve", help="Explicitly approve executing the consolidated verification plan"
    ),
    plan_id: Optional[str] = typer.Option(
        None, "--plan-id", help="Exact consolidated_plan_id from 'utavo verify plan'"
    ),
    suite_id: Optional[List[str]] = typer.Option(
        None, "--suite-id", help="Specific L4 suite UUID to include (repeatable)"
    ),
    policy: VerificationPolicy = typer.Option(
        VerificationPolicy.QUALIFICATION_FIRST,
        "--policy",
        help="Verification execution policy (qualification_first or diagnostic_continue)",
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="Per-invocation timeout in seconds"),
    seed: int = typer.Option(DEFAULT_SEED, "--seed", help="Deterministic verification seed"),
    pack: Optional[List[str]] = typer.Option(
        None, "--pack", help="Path to an approved specialized qualification pack JSON (repeatable)"
    ),
    as_json: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Execute the approved consolidated product verification plan."""
    svc = _get_service(ctx)
    try:
        vrun = svc.execute_verification(
            UUID(project_id),
            approved=approve,
            expected_plan_id=plan_id,
            suite_ids=_parse_suite_ids(suite_id),
            policy=policy,
            timeout_seconds=timeout,
            seed=seed,
            pack_paths=pack,
        )
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    if as_json:
        typer.echo(json.dumps(vrun.model_dump(mode="json"), indent=2, ensure_ascii=True))
    else:
        typer.echo(f"Verification Run ID:    {vrun.id}")
        typer.echo(f"Overall Verdict:        {vrun.overall_verdict.value}")
        typer.echo(f"Qualification Verdict:  {vrun.qualification_verdict.value}")
        typer.echo(f"L4 Verdict:             {vrun.l4_verdict.value}")
        if vrun.notes:
            typer.echo(f"Notes:                  {vrun.notes}")

    if vrun.overall_verdict != OverallVerificationVerdict.ACCEPTED:
        raise typer.Exit(1)


@verify_app.command("list")
def verify_list(
    ctx: typer.Context,
    project_id: Optional[str] = typer.Option(None, "--project-id", help="Filter by project UUID"),
    as_json: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List historical consolidated verification runs."""
    svc = _get_service(ctx)
    runs = svc.list_runs(project_id=UUID(project_id) if project_id else None)
    if as_json:
        typer.echo(json.dumps([r.model_dump(mode="json") for r in runs], indent=2))
        return
    for r in runs:
        typer.echo(
            f"{r.id}  overall={r.overall_verdict.value}  qual={r.qualification_verdict.value}  "
            f"l4={r.l4_verdict.value}  policy={r.policy.value}"
        )


@verify_app.command("show")
def verify_show(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Consolidated verification run UUID"),
    as_json: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Inspect a saved consolidated verification receipt."""
    svc = _get_service(ctx)
    try:
        vrun = svc.get_run(UUID(run_id))
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    if as_json:
        typer.echo(json.dumps(vrun.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return
    typer.echo(f"Verification Run ID:    {vrun.id}")
    typer.echo(f"Overall Verdict:        {vrun.overall_verdict.value}")
    typer.echo(f"Qualification Verdict:  {vrun.qualification_verdict.value} (run={vrun.qualification_run_id})")
    typer.echo(f"Capability Verdict:     {vrun.capability_verdict}")
    typer.echo(f"L4 Verdict:             {vrun.l4_verdict.value} (runs={', '.join(vrun.l4_run_ids) or 'none'})")
    typer.echo(f"Policy:                 {vrun.policy.value}")
