"""CLI commands for reusable test definitions, project suites, runs, and comparisons."""

import json
from pathlib import Path
from typing import Optional
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from ...models.testing import RunStatus
from ...persistence.database import Database
from ...services.project_service import ProjectService
from ...services.testing_service import TestingService

def_app = typer.Typer(
    name="def",
    help="Manage reusable test definitions",
    no_args_is_help=True,
)
suite_app = typer.Typer(
    name="suite",
    help="Manage project-specific test suites",
    no_args_is_help=True,
)
run_app = typer.Typer(
    name="run",
    help="Execute approved suites via ULVO, inspect evidence, and compare saved runs",
    no_args_is_help=True,
)


def _init_testing_ctx(ctx: typer.Context, db_path: Optional[Path]) -> None:
    parent_obj = ctx.parent.obj if ctx.parent and isinstance(ctx.parent.obj, dict) else {}
    resolved_db_path = db_path or parent_obj.get("db_path")
    db = Database(resolved_db_path) if resolved_db_path else (parent_obj.get("db") or Database())
    project_service = ProjectService(db)
    testing_service = TestingService(db, project_service)
    ctx.obj = {
        "db_path": db.db_path,
        "db": db,
        "project_service": project_service,
        "testing_service": testing_service,
    }


@def_app.callback()
def def_callback(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(None, "--db-path", "-d", help="Path to SQLite DB"),
) -> None:
    _init_testing_ctx(ctx, db_path)


@suite_app.callback()
def suite_callback(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(None, "--db-path", "-d", help="Path to SQLite DB"),
) -> None:
    _init_testing_ctx(ctx, db_path)


@run_app.callback()
def run_callback(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(None, "--db-path", "-d", help="Path to SQLite DB"),
) -> None:
    _init_testing_ctx(ctx, db_path)


# --- def commands ---


@def_app.command(name="add")
def def_add(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Unique name for the reusable test definition"),
    adapter: str = typer.Option("pytest", "--adapter", "-a", help="Fixed runner adapter"),
    target: str = typer.Option("tests", "--target", "-t", help="Default relative target path"),
    description: Optional[str] = typer.Option(None, "--description", help="Short description"),
    version: str = typer.Option("1.0.0", "--version", help="Definition version"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Register a reusable test definition."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        defn = svc.create_definition(
            name=name,
            adapter=adapter,
            target_pattern=target,
            description=description,
            version=version,
        )
        if json_output:
            typer.echo(defn.model_dump_json(indent=2))
        else:
            console.print("[green]Test definition registered.[/green]")
            console.print(f"  ID: [blue]{defn.id}[/blue]")
            console.print(f"  Name: {defn.name} (v{defn.version})")
            console.print(f"  Adapter: {defn.adapter}")
            console.print(f"  Default Target: {defn.target_pattern}")
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@def_app.command(name="list")
def def_list(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List reusable test definitions."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    defs = svc.list_definitions()
    if json_output:
        typer.echo(json.dumps([d.model_dump(mode="json") for d in defs], indent=2))
        return
    if not defs:
        console.print("[yellow]No test definitions registered.[/yellow]")
        return
    table = Table(title="Test Definitions", show_header=True, header_style="bold blue")
    table.add_column("ID", style="dim")
    table.add_column("Name")
    table.add_column("Adapter")
    table.add_column("Target")
    table.add_column("Version")
    for d in defs:
        table.add_row(str(d.id), d.name, d.adapter, d.target_pattern, d.version)
    console.print(table)


# --- suite commands ---


@suite_app.command(name="add")
def suite_add(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    definition_id: str = typer.Argument(..., help="Reusable test definition UUID"),
    name: str = typer.Option(..., "--name", "-n", help="Suite name unique within project"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Relative target path inside project"),
    approve: bool = typer.Option(False, "--approve", help="Approve this suite for ULVO execution"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Register a project-specific suite linked to a reusable test definition."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        suite = svc.register_suite(
            project_id=UUID(project_id),
            definition_id=UUID(definition_id),
            name=name,
            target_path=target,
            approved=approve,
        )
        if json_output:
            typer.echo(suite.model_dump_json(indent=2))
        else:
            console.print("[green]Project suite registered.[/green]")
            console.print(f"  ID: [blue]{suite.id}[/blue]")
            console.print(f"  Name: {suite.name}")
            console.print(f"  Target: {suite.target_path}")
            console.print(f"  Approved: {'Yes' if suite.approved else 'No'}")
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@suite_app.command(name="list")
def suite_list(
    ctx: typer.Context,
    project_id: Optional[str] = typer.Option(None, "--project-id", "-p", help="Filter by project UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List registered project suites."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        pid = UUID(project_id) if project_id else None
        suites = svc.list_suites(project_id=pid)
        if json_output:
            typer.echo(json.dumps([s.model_dump(mode="json") for s in suites], indent=2))
            return
        if not suites:
            console.print("[yellow]No project suites registered.[/yellow]")
            return
        table = Table(title="Project Suites", show_header=True, header_style="bold blue")
        table.add_column("ID", style="dim")
        table.add_column("Project ID", style="dim")
        table.add_column("Name")
        table.add_column("Target")
        table.add_column("Approved")
        for s in suites:
            table.add_row(str(s.id), str(s.project_id), s.name, s.target_path, "Yes" if s.approved else "No")
        console.print(table)
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


# --- run commands ---


@run_app.command(name="execute")
def run_execute(
    ctx: typer.Context,
    suite_id: str = typer.Argument(..., help="Registered project suite UUID"),
    provider: Optional[str] = typer.Option(None, "--provider", help="Execution provider: auto | native | ulvo"),
    python_exe: Optional[str] = typer.Option(None, "--python", help="Explicit Python interpreter path (native mode)"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output run receipt as JSON"),
) -> None:
    """Execute an approved project suite using native or ULVO execution provider.

    Exits with code 0 ONLY when verdict is `passed`. Failed, inconclusive,
    no_tests, error, and blocked runs exit with code 1.
    """
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        run = svc.execute_suite(UUID(suite_id), execution_mode=provider, python_executable=python_exe)
        if json_output:
            typer.echo(run.model_dump_json(indent=2))
        else:
            color = (
                "green"
                if run.status == RunStatus.PASSED
                else ("yellow" if run.status in (RunStatus.INCONCLUSIVE, RunStatus.NO_TESTS) else "red")
            )
            console.print(f"[{color}]Run Status: {run.status.value.upper()}[/{color}]")
            console.print(f"  Run ID: [blue]{run.id}[/blue]")
            console.print(f"  Exit Code: {run.exit_code}")
            console.print(
                f"  Counts: total={run.total} passed={run.passed} failed={run.failed} "
                f"errors={run.errors} skipped={run.skipped} xfailed={run.xfailed}"
            )
            console.print(f"  ULVO: {run.runtime_identity.ulvo_version} | env={run.runtime_identity.environment_id}")
            console.print(f"  Python: {run.runtime_identity.python_version} ({run.runtime_identity.python_executable})")
            if run.evidence_dir:
                console.print(f"  Evidence: {run.evidence_dir}")
            if run.notes:
                console.print(f"  Notes: {run.notes}")

        if not run.is_green:
            raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@run_app.command(name="list")
def run_list(
    ctx: typer.Context,
    suite_id: Optional[str] = typer.Option(None, "--suite-id", "-s", help="Filter by suite UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """List saved test runs."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        sid = UUID(suite_id) if suite_id else None
        runs = svc.list_runs(suite_id=sid)
        if json_output:
            typer.echo(json.dumps([r.model_dump(mode="json") for r in runs], indent=2))
            return
        if not runs:
            console.print("[yellow]No test runs recorded.[/yellow]")
            return
        table = Table(title="Saved Test Runs", show_header=True, header_style="bold blue")
        table.add_column("Run ID", style="dim")
        table.add_column("Status")
        table.add_column("Counts (P/F/E/S)")
        table.add_column("Exit")
        table.add_column("Environment")
        for r in runs:
            table.add_row(
                str(r.id),
                r.status.value,
                f"{r.passed}/{r.failed}/{r.errors}/{r.skipped} (of {r.total})",
                str(r.exit_code),
                r.runtime_identity.environment_id or "none",
            )
        console.print(table)
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@run_app.command(name="show")
def run_show(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Saved run UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Inspect a saved run receipt, its test items, and evidence file paths."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        run = svc.get_run(UUID(run_id))
        if json_output:
            typer.echo(run.model_dump_json(indent=2))
            return
        color = (
            "green"
            if run.status == RunStatus.PASSED
            else ("yellow" if run.status in (RunStatus.INCONCLUSIVE, RunStatus.NO_TESTS) else "red")
        )
        console.print(f"[bold blue]Run Receipt[/bold blue] ({run.id})")
        console.print(f"  Status: [{color}]{run.status.value}[/{color}] (exit_code={run.exit_code})")
        console.print(
            f"  Counts: total={run.total}, passed={run.passed}, failed={run.failed}, "
            f"errors={run.errors}, skipped={run.skipped}, xfailed={run.xfailed}"
        )
        console.print(f"  Runtime: {run.runtime_identity.ulvo_version} | {run.runtime_identity.environment_id}")
        console.print(f"  Python: {run.runtime_identity.python_version} ({run.runtime_identity.python_executable})")
        console.print(f"  Spec Hash: {run.runtime_identity.specification_hash}")
        console.print(f"  Evidence Dir: {run.evidence_dir}")
        if run.items:
            console.print("\n[bold blue]Test Items[/bold blue]")
            for item in run.items:
                console.print(f"  - [{item.status.value}] {item.nodeid} ({item.duration_ms:.1f}ms)")
                if item.message:
                    console.print(f"      Message: {item.message}")
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@run_app.command(name="compare")
def run_compare(
    ctx: typer.Context,
    baseline_run_id: str = typer.Argument(..., help="Baseline run UUID"),
    candidate_run_id: str = typer.Argument(..., help="Candidate run UUID"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
) -> None:
    """Compare two saved runs (status, counts, regressions, fixes, and comparability)."""
    svc: TestingService = ctx.obj["testing_service"]
    console = Console()
    err_console = Console(stderr=True)
    try:
        cmp = svc.compare_runs(UUID(baseline_run_id), UUID(candidate_run_id))
        if json_output:
            typer.echo(cmp.model_dump_json(indent=2))
            return
        console.print("[bold blue]Run Comparison[/bold blue]")
        console.print(f"  Baseline:  {cmp.baseline_run_id} ({cmp.baseline_status.value})")
        console.print(f"  Candidate: {cmp.candidate_run_id} ({cmp.candidate_status.value})")
        console.print(f"  Comparable: {'Yes' if cmp.comparable else 'No'}")
        for warn in cmp.comparability_warnings:
            console.print(f"  [yellow]Warning:[/yellow] {warn}")
        console.print(f"  Deltas: {cmp.count_deltas}")
        if cmp.regressions:
            console.print(f"  [red]Regressions:[/red] {', '.join(cmp.regressions)}")
        if cmp.fixes:
            console.print(f"  [green]Fixes:[/green] {', '.join(cmp.fixes)}")
        if cmp.added_tests:
            console.print(f"  Added: {', '.join(cmp.added_tests)}")
        if cmp.removed_tests:
            console.print(f"  Removed: {', '.join(cmp.removed_tests)}")
    except Exception as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)
