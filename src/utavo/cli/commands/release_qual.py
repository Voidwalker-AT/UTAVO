"""CLI commands for UTAVO v1.5.0 Universal Release Qualification & Operational Pipeline Execution."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from ...gateway.service import AgentGateway
from ..main import echo_json

release_qual_app = typer.Typer(
    name="release-qual",
    help="Universal Release Qualification & Operational CI Pipeline Verification",
    no_args_is_help=True,
)


def _emit(resp) -> None:
    echo_json(resp.result if resp.ok else resp)
    if not resp.ok:
        raise typer.Exit(code=1)


@release_qual_app.command("validate-profile")
def validate_profile_cmd(ctx: typer.Context, profile_file: Path = typer.Argument(..., exists=True)) -> None:
    raw = json.loads(profile_file.read_text(encoding="utf-8"))
    resp = AgentGateway(ctx.obj["db"]).release_validate_profile(raw)
    echo_json(resp.result if resp.ok else resp)
    if not resp.ok or not (resp.result or {}).get("valid", False):
        raise typer.Exit(code=1)


@release_qual_app.command("inspect-workflows")
def inspect_workflows_cmd(ctx: typer.Context, repo_root: Path = typer.Argument(..., exists=True)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_inspect_workflows(str(repo_root)))


@release_qual_app.command("resolve-plan")
def resolve_plan_cmd(
    ctx: typer.Context,
    profile_file: Path = typer.Argument(..., exists=True),
    working_dir: Path = typer.Option(..., "--working-dir", "-w"),
    target_revision: Optional[str] = typer.Option(None, "--revision", "-r"),
    execution_environment: Optional[str] = typer.Option(None, "--env"),
) -> None:
    raw = json.loads(profile_file.read_text(encoding="utf-8"))
    _emit(
        AgentGateway(ctx.obj["db"]).release_resolve_plan(
            raw,
            working_dir=str(working_dir),
            target_revision=target_revision,
            execution_environment=execution_environment,
        )
    )


@release_qual_app.command("show-plan")
def show_plan_cmd(ctx: typer.Context, plan_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_show_plan(plan_id))


@release_qual_app.command("preflight")
def preflight_cmd(ctx: typer.Context, plan_id: str = typer.Argument(...)) -> None:
    resp = AgentGateway(ctx.obj["db"]).release_preflight_plan(plan_id)
    echo_json(resp.result if resp.ok else resp)
    if not resp.ok or not (resp.result or {}).get("ready", False):
        raise typer.Exit(code=1)


@release_qual_app.command("approve-plan")
def approve_plan_cmd(
    ctx: typer.Context,
    plan_id: str = typer.Argument(...),
    approved_by: str = typer.Option(..., "--approved-by"),
    notes: str = typer.Option("", "--notes"),
) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_approve_plan(plan_id, approved_by=approved_by, notes=notes))


@release_qual_app.command("run")
def run_plan_cmd(ctx: typer.Context, plan_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_run_plan(plan_id))


@release_qual_app.command("status")
def status_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_run_status(run_id))


@release_qual_app.command("active")
def active_cmd(ctx: typer.Context) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_list_active_runs())


@release_qual_app.command("cancel")
def cancel_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_cancel_run(run_id))


@release_qual_app.command("reattach")
def reattach_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_reattach_run(run_id))


@release_qual_app.command("reconcile")
def reconcile_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_reconcile_run(run_id))


@release_qual_app.command("timeline")
def timeline_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_get_timeline(run_id))


@release_qual_app.command("audit")
def audit_cmd(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_audit_run(run_id))


@release_qual_app.command("export-evidence")
def export_evidence_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    output_zip: Path = typer.Option(..., "--output", "-o"),
) -> None:
    _emit(AgentGateway(ctx.obj["db"]).release_export_evidence(run_id, str(output_zip)))
