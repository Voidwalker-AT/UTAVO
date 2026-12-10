"""CLI commands for UTAVO integrated security profiles, assessments, and loopback resilience lab."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from ...security import (
    AssessmentMode,
    ResilienceMode,
    evaluate_profile_readiness,
    list_security_profiles,
    run_loopback_resilience_lab,
    run_security_assessment,
)

security_app = typer.Typer(
    name="security",
    help="Integrated security profiles, evidence-backed assessments, and loopback resilience lab",
    no_args_is_help=True,
)


@security_app.command("profiles")
def profiles_cmd(
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """List UTAVO security profiles and authorization gates."""
    profiles = list_security_profiles()
    if json_output:
        typer.echo(json.dumps([p.model_dump(mode="json") for p in profiles], indent=2, ensure_ascii=True))
        return
    for p in profiles:
        appr = "approval-required" if p.requires_explicit_approval else "read-only"
        typer.echo(f"- {p.id} ({p.mode}, {appr}): {p.name}")


@security_app.command("assess")
def assess_cmd(
    target: Path = typer.Argument(Path("."), help="Target repository directory to assess read-only"),
    mode: str = typer.Option("INTERNAL", "--mode", help="Assessment mode: INTERNAL, EXTERNAL, COMBINED"),
    profile: str = typer.Option("internal-repository", "--profile", help="Security profile ID"),
    approved: bool = typer.Option(False, "--approved", help="Explicit user approval for active profiles"),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """Run an evidence-backed read-only security assessment."""
    readiness = evaluate_profile_readiness(profile, str(target), approved=approved)
    if not readiness.ready:
        payload = {"ok": False, "readiness": readiness.model_dump(mode="json")}
        if json_output:
            typer.echo(json.dumps(payload, indent=2, ensure_ascii=True))
        else:
            typer.echo(f"BLOCKED ({readiness.decision}): {'; '.join(readiness.reasons)}")
        raise typer.Exit(code=2)

    try:
        mode_enum = AssessmentMode(mode.upper())
    except ValueError as exc:
        raise typer.BadParameter(f"Invalid mode '{mode}'. Choose INTERNAL, EXTERNAL, or COMBINED.") from exc

    report = run_security_assessment(str(target), mode=mode_enum, profile_id=profile)
    if json_output:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return
    typer.echo(f"UTAVO Security Assessment [{report.status.value}] - {report.target}")
    typer.echo(f"  Mode: {report.mode.value} | Profile: {report.profile_id} | Files scanned: {report.files_scanned}")
    typer.echo(f"  {report.summary}")
    for f in report.findings[:25]:
        loc = f"{f.location}:{f.line_number}" if f.line_number else f.location
        typer.echo(f"  - [{f.severity.value.upper()}] ({f.finding_class.value}) {f.title} @ {loc}")


@security_app.command("resilience-lab")
def resilience_lab_cmd(
    mode: str = typer.Option("BASELINE", "--mode", help="BASELINE, BURST, or DEFENSE_COMPARISON"),
    target_url: Optional[str] = typer.Option(None, "--target-url", help="Optional explicit 127.0.0.1 URL"),
    requests: int = typer.Option(12, "--requests", min=1, max=100, help="Bounded request count (1-100)"),
    concurrency: int = typer.Option(4, "--concurrency", min=1, max=16, help="Bounded concurrency (1-16)"),
    approved: bool = typer.Option(False, "--approved", help="Required explicit approval flag"),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """Run the strictly loopback-only (127.0.0.1) resilience lab."""
    try:
        mode_enum = ResilienceMode(mode.upper())
    except ValueError as exc:
        raise typer.BadParameter(f"Invalid mode '{mode}'. Choose BASELINE, BURST, or DEFENSE_COMPARISON.") from exc

    target_check = target_url or "ephemeral_loopback"
    readiness = evaluate_profile_readiness("approved-resilience", target_check, approved=approved)
    if not readiness.ready:
        payload = {"ok": False, "readiness": readiness.model_dump(mode="json")}
        if json_output:
            typer.echo(json.dumps(payload, indent=2, ensure_ascii=True))
        else:
            typer.echo(f"BLOCKED ({readiness.decision}): {'; '.join(readiness.reasons)}")
        raise typer.Exit(code=2)

    try:
        report = run_loopback_resilience_lab(
            mode=mode_enum,
            target_url=target_url,
            request_count=requests,
            concurrency=concurrency,
            approved=approved,
        )
    except (PermissionError, ValueError) as exc:
        if json_output:
            typer.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=True))
        else:
            typer.echo(f"REJECTED: {exc}")
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return
    typer.echo(f"UTAVO Loopback Resilience Lab [{report.mode.value}]")
    typer.echo(f"  Target: {report.target_url} | Requests: {report.requests_sent} | Avg: {report.avg_latency_ms}ms | P95: {report.p95_latency_ms}ms")
    typer.echo(f"  Status counts: {report.status_counts}")
