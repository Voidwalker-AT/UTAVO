"""CLI commands for centralized UTAVO domain and product qualification."""

import json
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from ...catalog.loader import CatalogError
from ...models.qualification import QualificationVerdict
from ...persistence.database import Database
from ...services.project_service import ProjectNotFoundError
from ...services.qualification_service import QualificationService

console = Console()
err_console = Console(stderr=True)

qualify_app = typer.Typer(
    name="qualify",
    help="Inspect centralized qualification catalog, classify products, plan, and run qualification via ULVO",
    no_args_is_help=True,
)


def _get_service(ctx: typer.Context, db_path: Optional[Path] = None) -> QualificationService:
    if db_path is not None:
        return QualificationService(Database(db_path))
    if ctx.obj and "db" in ctx.obj:
        return QualificationService(ctx.obj["db"])
    return QualificationService(Database())


@qualify_app.callback()
def qualify_callback(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(None, "--db-path", "-d", help="Path to SQLite DB"),
) -> None:
    if db_path is not None:
        ctx.obj = {"db_path": db_path, "db": Database(db_path)}


@qualify_app.command("catalog")
def list_catalog(
    ctx: typer.Context,
    level: Optional[str] = typer.Option(None, "--level", help="Filter by level (L0, L1, L2, L3)"),
    domain: Optional[str] = typer.Option(None, "--domain", help="Filter by domain"),
    category: Optional[str] = typer.Option(None, "--category", help="Filter by product category"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List reusable verification requirements in the central catalog."""
    svc = _get_service(ctx)
    reqs = svc.list_requirements(level=level, domain=domain, category=category)
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "catalog_version": svc.catalog.version,
                    "catalog_hash": svc.catalog.content_hash,
                    "requirements": [r.model_dump(mode="json") for r in reqs],
                },
                indent=2,
            )
        )
        return
    table = Table(title=f"UTAVO Central Catalog v{svc.catalog.version}")
    table.add_column("Level", style="cyan")
    table.add_column("ID", style="green")
    table.add_column("Mandatory")
    table.add_column("Adapter")
    table.add_column("Title")
    for r in reqs:
        table.add_row(r.level.value, r.id, "yes" if r.mandatory else "no", r.adapter_type, r.title)
    console.print(table)


@qualify_app.command("profiles")
def list_profiles(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List versioned qualification profiles."""
    svc = _get_service(ctx)
    profiles = svc.list_profiles()
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "catalog_version": svc.catalog.version,
                    "profiles": [p.model_dump(mode="json") for p in profiles],
                },
                indent=2,
            )
        )
        return
    table = Table(title="UTAVO Qualification Profiles")
    table.add_column("Profile ID", style="green")
    table.add_column("Version")
    table.add_column("Domain")
    table.add_column("Mandatory Reqs")
    table.add_column("Title")
    for p in profiles:
        table.add_row(p.id, p.version, p.domain, str(len(p.mandatory_requirement_ids)), p.title)
    console.print(table)


@qualify_app.command("classify")
def classify_product(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    domain: List[str] = typer.Option([], "--domain", help="Declared domain (repeatable)"),
    category: List[str] = typer.Option([], "--category", help="Declared product category (repeatable)"),
    capability: List[str] = typer.Option([], "--capability", help="Advertised capability (repeatable)"),
    profile: List[str] = typer.Option([], "--profile", help="Qualification profile ID (repeatable)"),
    entrypoint: Optional[str] = typer.Option(None, "--entrypoint", help="CLI entrypoint (script name or 'python -m mod')"),
    benign_arg: List[str] = typer.Option([], "--benign-arg", help="Declared benign invocation argument (repeatable)"),
    help_arg: List[str] = typer.Option([], "--help-arg", help="Declared help invocation argument (repeatable)"),
    invalid_arg: List[str] = typer.Option([], "--invalid-arg", help="Declared invalid invocation argument (repeatable)"),
    json_arg: List[str] = typer.Option([], "--json-arg", help="Declared JSON invocation argument (repeatable)"),
    adapter_arg: List[str] = typer.Option([], "--adapter-arg", help="Optional extra argument for structured verification adapter (repeatable)"),
    binding_file: Optional[Path] = typer.Option(None, "--binding-file", help="Path to declarative JSON product binding file (e.g. python_callable)"),
    binding_json: Optional[str] = typer.Option(None, "--binding-json", help="Inline declarative JSON product binding"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Register or update a product's domains, categories, capabilities, and verification contract."""
    svc = _get_service(ctx)
    try:
        pid = UUID(project_id)
    except ValueError as e:
        err_console.print(f"[red]Error:[/red] Invalid project UUID: {project_id}")
        raise typer.Exit(code=1) from e

    contract: Dict[str, Any] = {}
    if entrypoint:
        contract["entrypoint"] = entrypoint
    if benign_arg:
        contract["benign_args"] = list(benign_arg)
    if help_arg:
        contract["help_args"] = list(help_arg)
    if invalid_arg:
        contract["invalid_args"] = list(invalid_arg)
    if json_arg:
        contract["json_args"] = list(json_arg)
    if adapter_arg:
        contract["adapter_args"] = list(adapter_arg)
    if binding_file is not None:
        try:
            parsed_binding = json.loads(binding_file.read_text(encoding="utf-8"))
            contract["binding"] = parsed_binding
            if isinstance(parsed_binding, dict):
                for specialized_key in (
                    "orchestrator_binding",
                    "http_binding",
                    "service_binding",
                    "desktop_binding",
                    "utility_binding",
                    "db_binding",
                    "agent_binding",
                    "observability_binding",
                    "bridge_binding",
                ):
                    if specialized_key in parsed_binding:
                        contract[specialized_key] = parsed_binding[specialized_key]
        except (OSError, json.JSONDecodeError) as e:
            err_console.print(f"[red]Error:[/red] Failed to read binding file '{binding_file}': {e}")
            raise typer.Exit(code=1) from e
    elif binding_json is not None:
        try:
            parsed_binding = json.loads(binding_json)
            contract["binding"] = parsed_binding
            if isinstance(parsed_binding, dict):
                for specialized_key in (
                    "orchestrator_binding",
                    "http_binding",
                    "service_binding",
                    "desktop_binding",
                    "utility_binding",
                    "db_binding",
                    "agent_binding",
                    "observability_binding",
                    "bridge_binding",
                ):
                    if specialized_key in parsed_binding:
                        contract[specialized_key] = parsed_binding[specialized_key]
        except json.JSONDecodeError as e:
            err_console.print(f"[red]Error:[/red] Invalid --binding-json: {e}")
            raise typer.Exit(code=1) from e

    try:
        cls = svc.classify_project(
            project_id=pid,
            domains=list(domain),
            categories=list(category),
            capabilities=list(capability),
            profile_ids=list(profile),
            contract=contract,
        )
    except (ProjectNotFoundError, CatalogError, ValueError) as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1) from e

    if json_output:
        typer.echo(cls.model_dump_json(indent=2))
    else:
        console.print(f"[green]Classified project {cls.project_id}[/green]")
        console.print(f"  Profiles: {', '.join(cls.profile_ids) or '(derived from categories)'}")
        console.print(f"  Categories: {', '.join(cls.categories) or '(none)'}")
        console.print(f"  Capabilities: {', '.join(cls.capabilities) or '(none)'}")


@qualify_app.command("plan")
def show_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    seed: Optional[int] = typer.Option(None, "--seed", help="Explicit verification seed bound to plan_id"),
    random_seed: bool = typer.Option(False, "--random-seed", help="Generate a fresh per-run verification seed bound to plan_id"),
    pack: Optional[List[str]] = typer.Option(
        None, "--pack", help="Path to an approved specialized qualification pack JSON (repeatable)"
    ),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Resolve and inspect the deterministic qualification plan prior to approval."""
    svc = _get_service(ctx)
    chosen_seed = secrets.randbelow(2**31 - 1) + 1 if random_seed else (seed if seed is not None else 20260412)
    try:
        plan = svc.resolve_plan(UUID(project_id), seed=chosen_seed, pack_paths=pack)
    except (ProjectNotFoundError, CatalogError, ValueError) as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1) from e

    if json_output:
        typer.echo(plan.model_dump_json(indent=2))
        return

    table = Table(title=f"Qualification Plan (Catalog v{plan.catalog_version})")
    table.add_column("Level", style="cyan")
    table.add_column("Requirement", style="green")
    table.add_column("Mandatory")
    table.add_column("Adapter")
    table.add_column("Reason")
    for req in plan.applicable_requirements:
        table.add_row(
            req.level.value,
            f"{req.requirement_id}@{req.requirement_version}",
            "yes" if req.mandatory else "no",
            req.adapter_type,
            req.reason,
        )
    console.print(table)
    console.print(f"  Plan ID: {plan.plan_id}")
    console.print(f"  Seed: {plan.seed}")
    console.print(f"  Scope: {plan.qualification_scope}")
    if plan.missing_contract_fields:
        console.print(f"  Missing contract fields: {', '.join(plan.missing_contract_fields)}")
    if plan.contract_issues:
        for issue in plan.contract_issues:
            err_console.print(f"[red]Contract Issue:[/red] {issue}")
    if plan.conflicts:
        for c in plan.conflicts:
            err_console.print(f"[red]Conflict:[/red] {c}")


@qualify_app.command("run")
def run_qualification(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    approve: bool = typer.Option(
        False,
        "--approve",
        help="Explicitly approve executing the resolved qualification plan via ULVO (requires --plan-id)",
    ),
    plan_id: Optional[str] = typer.Option(
        None,
        "--plan-id",
        help="Required with --approve: deterministic plan_id from 'utavo qualify plan'",
    ),
    timeout: float = typer.Option(
        30.0,
        "--timeout",
        help="Per-invocation execution timeout in seconds",
    ),
    seed: int = typer.Option(
        20260412,
        "--seed",
        help="Verification seed matching the inspected qualification plan",
    ),
    pack: Optional[List[str]] = typer.Option(
        None, "--pack", help="Path to an approved specialized qualification pack JSON (repeatable)"
    ),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Execute the resolved qualification plan through ULVO."""
    svc = _get_service(ctx)
    try:
        qrun = svc.execute_qualification(
            UUID(project_id),
            approved=approve,
            expected_plan_id=plan_id,
            timeout_seconds=timeout,
            seed=seed,
            pack_paths=pack,
        )
    except (ProjectNotFoundError, CatalogError, ValueError) as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1) from e

    if json_output:
        typer.echo(qrun.model_dump_json(indent=2))
    else:
        color = "green" if qrun.verdict == QualificationVerdict.QUALIFIED else "red"
        console.print(f"[{color}]Verdict: {qrun.verdict.value}[/{color}] (Run ID: {qrun.id})")
        if qrun.plan_id:
            console.print(f"  Plan ID: {qrun.plan_id}")
        for r in qrun.results:
            console.print(f"  - [{r.level.value}] {r.requirement_id}: {r.verdict.value} ({r.message or ''})")
        if qrun.evidence_dir:
            console.print(f"  Evidence: {qrun.evidence_dir}")

    if not qrun.is_qualified:
        raise typer.Exit(code=1)


@qualify_app.command("list")
def list_runs(
    ctx: typer.Context,
    project_id: Optional[str] = typer.Option(None, "--project", "-p", help="Filter by project UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List saved qualification runs."""
    svc = _get_service(ctx)
    pid = UUID(project_id) if project_id else None
    runs = svc.list_runs(project_id=pid)
    if json_output:
        typer.echo(json.dumps([r.model_dump(mode="json") for r in runs], indent=2))
        return
    table = Table(title="Saved Qualification Runs")
    table.add_column("Run ID")
    table.add_column("Verdict")
    table.add_column("Profiles")
    table.add_column("Catalog")
    for r in runs:
        table.add_row(str(r.id), r.verdict.value, ", ".join(r.profile_ids), r.catalog_version)
    console.print(table)


@qualify_app.command("show")
def show_run(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Qualification run UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Show detailed qualification results and evidence paths for a saved run."""
    svc = _get_service(ctx)
    try:
        qrun = svc.get_run(UUID(run_id))
    except ValueError as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1) from e

    if json_output:
        typer.echo(qrun.model_dump_json(indent=2))
        return
    console.print(f"Qualification Run {qrun.id} — Verdict: {qrun.verdict.value}")
    if qrun.plan_id:
        console.print(f"  Plan ID: {qrun.plan_id}")
    console.print(f"  Catalog: v{qrun.catalog_version} ({qrun.catalog_hash[:12]})")
    console.print(f"  Profiles: {', '.join(qrun.profile_ids)}")
    console.print(f"  ULVO Env: {qrun.runtime_identity.environment_id or '(unresolved)'}")
    if qrun.provenance:
        console.print(f"  Scope: {qrun.provenance.qualification_scope}")
        src_id = qrun.provenance.source_identity
        console.print(
            f"  Source Identity: {src_id.get('kind')} "
            f"(git_head={src_id.get('git_head')}, dirty={src_id.get('git_dirty')})"
        )
    console.print(f"  Evidence: {qrun.evidence_dir}")
    for r in qrun.results:
        console.print(f"  - [{r.level.value}] {r.requirement_id}@{r.requirement_version}: {r.verdict.value} — {r.message}")
