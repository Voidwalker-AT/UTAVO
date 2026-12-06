"""Main CLI entry point for UTAVO."""

from pathlib import Path
from typing import Optional

import typer

from .. import __version__
from ..persistence.database import Database

app = typer.Typer(
    name="utavo",
    help="UTAVO (Universal Test and Verification Orchestrator) - centralized testing module",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


def print_version() -> None:
    """Print version and exit."""
    typer.echo(f"UTAVO version {__version__}")
    raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    db_path: Optional[Path] = typer.Option(
        None,
        "--db-path",
        "-d",
        help="Path to the SQLite database file (env: UTAVO_DB_PATH or legacy PROOFSTACK_DB_PATH)",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        "-v",
        help="Show version and exit",
        callback=lambda v: print_version() if v else v,
        is_eager=True,
    ),
) -> None:
    """UTAVO CLI."""
    db = Database(db_path)
    ctx.obj = {"db_path": db.db_path, "db": db}


from .commands import agent, mcp, project, qualify, testing, verify  # noqa: E402

app.add_typer(project.project_app, name="project", help="Manage projects and static discovery")
app.add_typer(testing.def_app, name="def", help="Manage reusable test definitions")
app.add_typer(testing.suite_app, name="suite", help="Manage project-specific test suites")
app.add_typer(testing.run_app, name="run", help="Execute approved suites via ULVO and compare runs")
app.add_typer(
    qualify.qualify_app,
    name="qualify",
    help="Centralized domain/product qualification catalog, planning, and execution",
)
app.add_typer(
    verify.verify_app,
    name="verify",
    help="Consolidated product verification combining centralized qualification and L4 suites",
)
app.add_typer(
    agent.agent_app,
    name="agent",
    help="AI-native structured JSON gateway for capability discovery, planning, approved execution, and evidence retrieval",
)
app.add_typer(
    mcp.mcp_app,
    name="mcp",
    help="Local stdio Model Context Protocol (MCP) server over UTAVO Agent Gateway",
)


@app.command()
def info(ctx: typer.Context) -> None:
    """Show information about UTAVO."""
    db: Database = ctx.obj["db"]
    typer.echo(f"UTAVO version {__version__}")
    typer.echo("Universal Test and Verification Orchestrator")
    typer.echo("")
    typer.echo("Database location:")
    typer.echo(f"  {db.db_path}")
