"""CLI commands for UTAVO v1.5.0 Universal Release Qualification (read-only inspection & validation)."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from ...gateway.service import AgentGateway
from ..main import echo_json

release_qual_app = typer.Typer(
    name="release-qual",
    help="Universal Release Qualification & read-only CI workflow verification",
    no_args_is_help=True,
)


@release_qual_app.command("validate-profile")
def validate_profile_cmd(
    ctx: typer.Context,
    profile_file: Path = typer.Argument(..., exists=True, readable=True, help="Path to JSON release qualification profile"),
) -> None:
    """Validate a ReleaseQualificationProfile JSON file and its stage DAG."""
    raw = json.loads(profile_file.read_text(encoding="utf-8"))
    gw = AgentGateway(ctx.obj["db"])
    resp = gw.release_validate_profile(raw)
    echo_json(resp.result if resp.ok else resp)
    if not resp.ok or not (resp.result or {}).get("valid", False):
        raise typer.Exit(code=1)


@release_qual_app.command("inspect-workflows")
def inspect_workflows_cmd(
    ctx: typer.Context,
    repo_root: Path = typer.Argument(..., exists=True, help="Repository root containing .github/workflows"),
) -> None:
    """Inspect .github/workflows/*.yml|yaml read-only (never executes untrusted workflow YAML)."""
    gw = AgentGateway(ctx.obj["db"])
    resp = gw.release_inspect_workflows(str(repo_root))
    echo_json(resp.result if resp.ok else resp)
    if not resp.ok:
        raise typer.Exit(code=1)
