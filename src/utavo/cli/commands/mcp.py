"""CLI commands for UTAVO's local stdio MCP server (`utavo mcp`)."""

import json

import typer

from ...gateway.service import AgentGateway
from ...mcp.server import UtavoMcpServer
from ...persistence.database import Database

mcp_app = typer.Typer(
    name="mcp",
    help="Local stdio Model Context Protocol (MCP) server over UTAVO Agent Gateway",
    no_args_is_help=True,
)


@mcp_app.command("serve")
def cmd_serve(
    ctx: typer.Context,
    allow_execution: bool = typer.Option(
        False,
        "--allow-execution",
        help="Explicitly permit plan-bound verification/retest execution over local MCP (default: read-only/planning).",
    ),
) -> None:
    """Start the local newline-delimited JSON-RPC 2.0 MCP server on stdio."""
    db: Database = ctx.obj["db"]
    gw = AgentGateway(db)
    server = UtavoMcpServer(gw, allow_execution=allow_execution)
    server.serve_stdio()


@mcp_app.command("manifest")
def cmd_manifest(
    ctx: typer.Context,
    allow_execution: bool = typer.Option(False, "--allow-execution"),
) -> None:
    """Print the machine-readable MCP server capability manifest as JSON."""
    db: Database = ctx.obj["db"]
    gw = AgentGateway(db)
    server = UtavoMcpServer(gw, allow_execution=allow_execution)
    typer.echo(json.dumps(server.capability_manifest(), indent=2))
