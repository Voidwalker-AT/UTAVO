"""Project management and read-only discovery CLI commands."""

import json
from pathlib import Path
from typing import Optional
from uuid import UUID

import typer
from rich.console import Console
from rich.table import Table

from ...persistence.database import Database
from ...services.discovery_service import DiscoveryService
from ...services.project_service import (
    ProjectAlreadyExistsError,
    ProjectNotFoundError,
    ProjectService,
)

project_app = typer.Typer(
    name="project",
    help="Manage projects and run read-only static discovery",
    no_args_is_help=True,
)


def get_console() -> Console:
    return Console()


def get_err_console() -> Console:
    return Console(stderr=True)


@project_app.callback()
def project_callback(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(
        None,
        "--db-path",
        "-d",
        help="Path to the SQLite database file",
    ),
) -> None:
    """Project command group."""
    parent_obj = ctx.parent.obj if ctx.parent and isinstance(ctx.parent.obj, dict) else {}
    resolved_db_path = db_path or parent_obj.get("db_path")
    db = Database(resolved_db_path) if resolved_db_path else (parent_obj.get("db") or Database())
    project_service = ProjectService(db)
    discovery_service = DiscoveryService(db, project_service)

    ctx.obj = {
        "db_path": db.db_path,
        "db": db,
        "project_service": project_service,
        "discovery_service": discovery_service,
    }


@project_app.command(name="add")
def project_add(
    ctx: typer.Context,
    path: Path = typer.Argument(
        ...,
        help="Path to the project directory",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        resolve_path=True,
    ),
    name: Optional[str] = typer.Option(
        None,
        "--name",
        "-n",
        help="Optional human-readable name for the project",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output as JSON",
    ),
) -> None:
    """Register a new project."""
    project_service: ProjectService = ctx.obj["project_service"]
    console = get_console()
    err_console = get_err_console()

    try:
        project = project_service.register(path, name)
        if json_output:
            typer.echo(
                json.dumps(
                    {
                        "id": str(project.id),
                        "path": str(project.path),
                        "name": project.name,
                        "display_name": project.display_name,
                        "registered_at": project.registered_at.isoformat(),
                    },
                    indent=2,
                )
            )
        else:
            console.print("[green]Project registered successfully.[/green]")
            console.print(f"  ID: [blue]{project.id}[/blue]")
            console.print(f"  Path: {project.path}")
            console.print(f"  Name: {project.display_name}")
    except (ProjectAlreadyExistsError, ValueError) as e:
        err_console.print(f"[red]Error:[/red] {e}")
        raise typer.Exit(code=1)


@project_app.command(name="list")
def project_list(
    ctx: typer.Context,
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output as JSON",
    ),
) -> None:
    """List all registered projects."""
    project_service: ProjectService = ctx.obj["project_service"]
    console = get_console()
    err_console = get_err_console()

    try:
        projects = project_service.list_all()

        if not projects:
            if json_output:
                typer.echo("[]")
            else:
                console.print("[yellow]No projects registered[/yellow]")
            return

        if json_output:
            output = [
                {
                    "id": str(p.id),
                    "path": str(p.path),
                    "name": p.name,
                    "display_name": p.display_name,
                    "registered_at": p.registered_at.isoformat(),
                    "updated_at": p.updated_at.isoformat(),
                }
                for p in projects
            ]
            typer.echo(json.dumps(output, indent=2))
        else:
            table = Table(
                title="Registered Projects",
                show_header=True,
                header_style="bold blue",
            )
            table.add_column("ID", style="dim")
            table.add_column("Name")
            table.add_column("Path")
            table.add_column("Registered", justify="right")

            for p in projects:
                table.add_row(
                    str(p.id),
                    p.display_name,
                    str(p.path),
                    p.registered_at.strftime("%Y-%m-%d %H:%M"),
                )

            console.print(table)
            console.print(f"\n[dim]Total: {len(projects)} project(s)[/dim]")
    except Exception as e:
        err_console.print(f"[red]Error listing projects:[/red] {e}")
        raise typer.Exit(code=1)


@project_app.command(name="analyze")
def project_analyze(
    ctx: typer.Context,
    project_id: str = typer.Argument(
        ...,
        help="Project ID to analyze",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output as JSON",
    ),
) -> None:
    """Analyze a registered project (read-only static discovery)."""
    project_service: ProjectService = ctx.obj["project_service"]
    discovery_service: DiscoveryService = ctx.obj["discovery_service"]
    console = get_console()
    err_console = get_err_console()

    try:
        try:
            project_uuid = UUID(project_id)
        except ValueError:
            err_console.print(f"[red]Error:[/red] Invalid project ID: {project_id}")
            raise typer.Exit(code=1)

        try:
            project = project_service.get_by_id(project_uuid)
        except ProjectNotFoundError:
            err_console.print(f"[red]Error:[/red] Project not found: {project_id}")
            raise typer.Exit(code=1)

        if not json_output:
            console.print(f"Analyzing project: [blue]{project.display_name}[/blue]")
            console.print(f"  Path: {project.path}")

        snapshot = discovery_service.analyze_project(project_uuid)

        if json_output:
            output = {
                "snapshot_id": str(snapshot.id),
                "project_id": str(snapshot.project_id),
                "created_at": snapshot.created_at.isoformat(),
                "incomplete": snapshot.incomplete,
                "stats": {
                    "files_scanned": snapshot.stats.files_scanned,
                    "files_analyzed": snapshot.stats.files_analyzed,
                    "bytes_read": snapshot.stats.bytes_read,
                    "directories_skipped": snapshot.stats.directories_skipped,
                    "files_skipped": snapshot.stats.files_skipped,
                    "duration_ms": snapshot.stats.duration_ms,
                },
                "languages": snapshot.language_names,
                "frameworks": snapshot.framework_names,
                "test_tools": snapshot.test_tool_names,
                "warnings": [
                    {"code": w.code.value, "message": w.message, "path": w.path}
                    for w in snapshot.warnings
                ],
                "findings": [
                    {
                        "category": f.category.value,
                        "name": f.name,
                        "version": f.version,
                        "confidence": f.confidence.value,
                        "evidence_count": len(f.evidence),
                        "evidence": [
                            {
                                "type": ev.type.value,
                                "path": ev.path,
                                "description": ev.description,
                            }
                            for ev in f.evidence
                        ],
                    }
                    for f in snapshot.findings
                ],
            }
            typer.echo(json.dumps(output, indent=2, default=str))
        else:
            console.print("\n[green]Analysis Complete[/green]\n")
            console.print(f"Snapshot ID: [blue]{snapshot.id}[/blue]")
            console.print(f"Created: {snapshot.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
            console.print(f"Duration: [yellow]{snapshot.stats.duration_ms:.1f}ms[/yellow]\n")

            console.print("[bold blue]Statistics[/bold blue]")
            console.print(f"  Files scanned: {snapshot.stats.files_scanned}")
            console.print(f"  Files analyzed: {snapshot.stats.files_analyzed}")
            console.print(f"  Bytes read: {snapshot.stats.bytes_read:,}")
            console.print(f"  Directories skipped: {snapshot.stats.directories_skipped}")
            console.print(f"  Files skipped: {snapshot.stats.files_skipped}")
            console.print()

            if snapshot.languages:
                console.print("[bold blue]Languages[/bold blue]")
                for lang in snapshot.languages:
                    console.print(f"  - [green]{lang.name}[/green] ({lang.confidence.value})")
                    for ev in lang.evidence:
                        console.print(f"    Evidence: {ev.description} [{ev.path}]")
                console.print()

            if snapshot.frameworks:
                console.print("[bold blue]Frameworks[/bold blue]")
                for fw in snapshot.frameworks:
                    console.print(f"  - [cyan]{fw.name}[/cyan] ({fw.confidence.value})")
                    for ev in fw.evidence:
                        console.print(f"    Evidence: {ev.description} [{ev.path}]")
                console.print()

            if snapshot.test_tools:
                console.print("[bold blue]Test Tools[/bold blue]")
                for tool in snapshot.test_tools:
                    console.print(f"  - [magenta]{tool.name}[/magenta] ({tool.confidence.value})")
                    for ev in tool.evidence:
                        console.print(f"    Evidence: {ev.description} [{ev.path}]")
                console.print()

            if snapshot.warnings:
                console.print("[bold yellow]Warnings[/bold yellow]")
                for warning in snapshot.warnings:
                    color = "red" if warning.code.value == "limit_exceeded" else "yellow"
                    console.print(f"  - [{color}]{warning.code.value}[/{color}]: {warning.message}")
                console.print()

            if snapshot.incomplete:
                console.print("[yellow]Note: Analysis was incomplete due to scanner limits.[/yellow]")

            if not snapshot.languages and not snapshot.frameworks and not snapshot.test_tools:
                console.print("[yellow]No languages, frameworks, or test tools detected.[/yellow]")

    except ProjectNotFoundError:
        err_console.print(f"[red]Error:[/red] Project not found: {project_id}")
        raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as e:
        err_console.print(f"[red]Error analyzing project:[/red] {e}")
        raise typer.Exit(code=1)


@project_app.command(name="show")
def project_show(
    ctx: typer.Context,
    project_id: str = typer.Argument(
        ...,
        help="Project ID to show",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output as JSON",
    ),
    snapshots: bool = typer.Option(
        False,
        "--snapshots",
        "-s",
        help="Show discovery snapshots",
    ),
) -> None:
    """Show details of a registered project."""
    project_service: ProjectService = ctx.obj["project_service"]
    discovery_service: DiscoveryService = ctx.obj["discovery_service"]
    console = get_console()
    err_console = get_err_console()

    try:
        try:
            project_uuid = UUID(project_id)
        except ValueError:
            err_console.print(f"[red]Error:[/red] Invalid project ID: {project_id}")
            raise typer.Exit(code=1)

        try:
            project = project_service.get_by_id(project_uuid)
        except ProjectNotFoundError:
            err_console.print(f"[red]Error:[/red] Project not found: {project_id}")
            raise typer.Exit(code=1)

        if json_output:
            output: dict[str, object] = {
                "id": str(project.id),
                "path": str(project.path),
                "name": project.name,
                "display_name": project.display_name,
                "registered_at": project.registered_at.isoformat(),
                "updated_at": project.updated_at.isoformat(),
                "metadata": project.metadata,
            }

            if snapshots:
                snapshots_list = discovery_service.get_snapshots(project_uuid)
                output["snapshots"] = [
                    {
                        "id": str(s.id),
                        "created_at": s.created_at.isoformat(),
                        "incomplete": s.incomplete,
                        "languages": s.language_names,
                        "frameworks": s.framework_names,
                        "test_tools": s.test_tool_names,
                        "warning_count": len(s.warnings),
                    }
                    for s in snapshots_list
                ]

            typer.echo(json.dumps(output, indent=2, default=str))
        else:
            console.print("[bold blue]Project Details[/bold blue]\n")
            console.print(f"  ID: [dim]{project.id}[/dim]")
            console.print(f"  Name: {project.display_name}")
            console.print(f"  Path: {project.path}")
            console.print(f"  Registered: {project.registered_at.strftime('%Y-%m-%d %H:%M:%S')}")
            console.print(f"  Updated: {project.updated_at.strftime('%Y-%m-%d %H:%M:%S')}")

            if project.metadata:
                console.print("\n  Metadata:")
                for key, value in project.metadata.items():
                    console.print(f"    {key}: {value}")

            if snapshots:
                snapshots_list = discovery_service.get_snapshots(project_uuid)
                if snapshots_list:
                    console.print(f"\n[bold blue]Discovery Snapshots ({len(snapshots_list)})[/bold blue]")
                    latest = snapshots_list[0]
                    console.print("\n  Latest Snapshot:")
                    console.print(f"    ID: [dim]{latest.id}[/dim]")
                    console.print(f"    Created: {latest.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
                    console.print(
                        f"    Languages: {', '.join(latest.language_names) if latest.language_names else 'None'}"
                    )
                    console.print(
                        f"    Frameworks: {', '.join(latest.framework_names) if latest.framework_names else 'None'}"
                    )
                    console.print(
                        f"    Test Tools: {', '.join(latest.test_tool_names) if latest.test_tool_names else 'None'}"
                    )
                    console.print(f"    Incomplete: {'Yes' if latest.incomplete else 'No'}")
                    console.print(f"    Warnings: {len(latest.warnings)}")
                else:
                    console.print("\n[yellow]No discovery snapshots yet[/yellow]")

    except ProjectNotFoundError:
        err_console.print(f"[red]Error:[/red] Project not found: {project_id}")
        raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as e:
        err_console.print(f"[red]Error showing project:[/red] {e}")
        raise typer.Exit(code=1)
