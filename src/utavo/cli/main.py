"""Main CLI entry point for UTAVO."""

from pathlib import Path
from typing import Optional

import typer
import sys as _sys


def _ensure_utf8_stdio() -> None:
    """Ensure stdout/stderr never crash with UnicodeEncodeError on Windows cp1252."""
    for stream in (_sys.stdout, _sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def echo_json(obj: object) -> None:
    """Emit RFC-8259 ASCII-safe JSON to stdout so Windows CP1252 subprocesses never fail."""
    import json as _json

    payload = obj.model_dump(mode="json") if hasattr(obj, "model_dump") else obj
    typer.echo(_json.dumps(payload, indent=2, ensure_ascii=True))


_ensure_utf8_stdio()

from .. import __version__
from ..persistence.database import Database

app = typer.Typer(
    name="utavo",
    help="UTAVO (Universal Test and Verification Orchestrator) - centralized testing module",
    no_args_is_help=True,
    rich_markup_mode="rich" if _sys.stdout.isatty() else None,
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
    _ensure_utf8_stdio()
    if ctx.invoked_subcommand == "logo":
        ctx.obj = {"db_path": db_path, "db": None}
        return
    db = Database(db_path)
    ctx.obj = {"db_path": db.db_path, "db": db}


from . import legal_telemetry  # noqa: E402
from .commands import agent, dogfood, mcp, project, provider, qualify, release_qual, security, testing, verify, workbench  # noqa: E402

app.add_typer(project.project_app, name="project", help="Manage projects and static discovery")
app.add_typer(legal_telemetry.legal_app, name="legal", help="View local licence, Terms of Use, and Privacy Policy offline")
app.add_typer(legal_telemetry.telemetry_app, name="telemetry", help="Manage optional privacy-preserving diagnostic reporting (default: off)")
app.add_typer(provider.provider_app, name="provider", help="Inspect execution providers (native / optional ULVO), runtimes, and project environments")
app.add_typer(workbench.workbench_app, name="workbench", help="Editable architecture/module mapping, custom test validation, scoped planning, automation policy, and backlog")
app.add_typer(dogfood.dogfood_app, name="dogfood", help="Operational software dogfooding, real desktop/CLI interaction, scenario approval, and evidence")
app.add_typer(release_qual.release_qual_app, name="release-qual", help="Universal Release Qualification & read-only CI workflow verification")
app.add_typer(testing.def_app, name="def", help="Manage reusable test definitions")
app.add_typer(testing.suite_app, name="suite", help="Manage project-specific test suites")
app.add_typer(testing.run_app, name="run", help="Execute approved suites (native or ULVO) and compare runs")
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
    security.security_app,
    name="security",
    help="Integrated security profiles, evidence-backed assessments, and loopback resilience lab",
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


@app.command()
def doctor(
    ctx: typer.Context,
    provider_mode: Optional[str] = typer.Option(
        None, "--provider", help="Check specific provider mode: auto | native | ulvo"
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON diagnostics"),
) -> None:
    """Verify UTAVO installation, SQLite database, central catalog, native provider, and optional ULVO accelerator."""
    import json as _json
    import sys as _sys
    from ..catalog.loader import load_default_catalog
    from ..execution.providers import (
        ExecutionMode,
        ProviderUnavailableError,
        detect_ulvo_provider,
        discover_runtimes,
        resolve_execution_mode,
        select_execution_provider,
    )

    db: Database = ctx.obj["db"]
    checks = []

    py_ok = _sys.version_info >= (3, 12)
    checks.append({
        "name": "python_version",
        "ok": py_ok,
        "required": True,
        "detail": f"{_sys.version_info.major}.{_sys.version_info.minor}.{_sys.version_info.micro}",
    })

    db_ok = db.db_path.parent.exists()
    checks.append({"name": "database_ready", "ok": db_ok, "required": True, "detail": str(db.db_path)})

    try:
        cat = load_default_catalog()
        cat_ok = len(cat.profiles) > 0 and len(cat.requirements) > 0
        cat_detail = f"catalog v{getattr(cat, 'version', '1.0.0')}: {len(cat.profiles)} profiles, {len(cat.requirements)} requirements"
    except Exception as exc:
        cat_ok = False
        cat_detail = str(exc)
    checks.append({"name": "central_catalog", "ok": cat_ok, "required": True, "detail": cat_detail})

    resolved_mode, precedence_source = resolve_execution_mode(invocation_mode=provider_mode)
    ulvo_probe = detect_ulvo_provider()
    runtimes = discover_runtimes(include_versions=False)
    available_runtimes = [r.tool for r in runtimes if r.available]

    checks.append({
        "name": "native_provider",
        "ok": True,
        "required": True,
        "detail": f"ready (python={_sys.executable}; detected tools: {', '.join(available_runtimes[:8]) or 'python'})",
    })

    ulvo_required = resolved_mode == ExecutionMode.ULVO
    ulvo_ok = ulvo_probe.available and ulvo_probe.compatible
    ulvo_detail = (
        f"{ulvo_probe.executable} ({ulvo_probe.version})"
        if ulvo_ok
        else f"{ulvo_probe.reason} ({'required by --provider ulvo' if ulvo_required else 'optional accelerator'})"
    )
    checks.append({
        "name": "ulvo_runtime",
        "ok": ulvo_ok if ulvo_required else True,
        "available": ulvo_ok,
        "required": ulvo_required,
        "optional": not ulvo_required,
        "detail": ulvo_detail,
    })

    active_provider = None
    selection_reason = ""
    provider_error = None
    try:
        _, selection = select_execution_provider(mode=provider_mode)
        active_provider = selection.selected_provider
        selection_reason = selection.selection_reason
    except ProviderUnavailableError as exc:
        provider_error = str(exc)

    overall_ok = all(c["ok"] for c in checks) and provider_error is None
    payload = {
        "ok": overall_ok,
        "utavo_version": __version__,
        "requested_mode": resolved_mode.value,
        "precedence_source": precedence_source,
        "active_provider": active_provider,
        "selection_reason": selection_reason,
        "native_available": True,
        "ulvo_available": ulvo_ok,
        "ulvo_optional": not ulvo_required,
        "discovered_runtimes": available_runtimes,
        "provider_error": provider_error,
        "checks": checks,
    }
    if json_output:
        typer.echo(_json.dumps(payload, indent=2))
    else:
        typer.echo(f"UTAVO Doctor (v{__version__}) - {'HEALTHY' if overall_ok else 'ISSUES DETECTED'}")
        typer.echo(f"  Active Provider: {active_provider or 'unavailable'} (mode={resolved_mode.value}, source={precedence_source})")
        for c in checks:
            if c.get("optional") and not c.get("available"):
                mark = "OPTIONAL"
            else:
                mark = "OK" if c["ok"] else "FAIL"
            typer.echo(f"  [{mark}] {c['name']}: {c['detail']}")
    if not overall_ok:
        raise typer.Exit(code=1)


@app.command("inspect")
def inspect_cmd(
    path: Path = typer.Argument(Path("."), help="Path to the project directory to inspect read-only"),
    json_output: bool = typer.Option(False, "--json", help="Emit structured JSON onboarding report"),
) -> None:
    """Read-only universal project inspection: AST signals, domain/category suggestions, and candidate bindings."""
    import json as _json
    from ..discovery.onboarding import inspect_project_for_onboarding

    report = inspect_project_for_onboarding(path)
    if json_output:
        typer.echo(_json.dumps(report.model_dump(mode="json"), indent=2))
        return
    typer.echo(f"UTAVO Project Inspection: {report.project_root}")
    typer.echo(f"  Files scanned: {report.files_scanned} | ULVO manifest: {report.ulvo_manifest_present} | L4 tests: {report.l4_tests_detected}")
    if not report.suggestions:
        typer.echo("  No concrete profile suggestions matched; manual explicit classification required.")
    for s in report.suggestions:
        typer.echo(f"  - [{s.confidence.upper()}] {s.category} (domain={s.domain}, evidence={len(s.evidence)})")
        if s.suggested_capabilities:
            typer.echo(f"      capabilities: {', '.join(s.suggested_capabilities)}")
    if report.candidate_bindings:
        typer.echo(f"  Candidate bindings ({len(report.candidate_bindings)}):")
        for cb in report.candidate_bindings:
            typer.echo(f"    - [{cb.status}] {cb.category} ({cb.binding_kind}): {cb.validation_reason}")


@app.command("suggest")
def suggest_cmd(
    path: Path = typer.Argument(Path("."), help="Path to the project directory"),
    json_output: bool = typer.Option(True, "--json/--text", help="Output JSON (default) or human text"),
) -> None:
    """Alias for read-only onboarding suggestions (evidence-backed, never auto-applied)."""
    inspect_cmd(path=path, json_output=json_output)


@app.command("conclude")
def conclude_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Consolidated verification run UUID"),
    fmt: str = typer.Option("human", "--format", "-f", help="Output format: human | json | agent"),
) -> None:
    """Render universal qualification conclusion (L0-L4 vs V0-V4) for a completed verification run."""
    import json as _json
    from uuid import UUID
    from ..services.conclusions import build_universal_conclusion, render_conclusion_agent_compact, render_conclusion_human
    from ..services.project_service import ProjectService
    from ..services.qualification_service import QualificationService
    from ..services.reporting_service import ReportingService
    from ..services.verification_service import VerificationService

    db: Database = ctx.obj["db"]
    ps = ProjectService(db)
    qs = QualificationService(db)
    vs = VerificationService(db)
    rs = ReportingService(ps, qs, vs)
    report = rs.build_consolidated_report(UUID(run_id))
    conclusion = report.get("conclusion") or build_universal_conclusion(report)
    if fmt == "json":
        typer.echo(_json.dumps(conclusion, indent=2))
    elif fmt == "agent":
        typer.echo(_json.dumps(render_conclusion_agent_compact(conclusion), separators=(",", ":")))
    else:
        typer.echo(render_conclusion_human(conclusion))


if __name__ == "__main__":
    app()


@app.command("logo")
def logo(
    color: str = typer.Option(
        "auto",
        "--color",
        help="Color mode: auto, always, or never",
    ),
    ascii_only: bool = typer.Option(
        False,
        "--ascii",
        help="Force 7-bit ASCII grayscale rendering (Tier 5)",
    ),
    tier: str = typer.Option(
        "auto",
        "--tier",
        help="Explicit rendering tier: auto, truecolor, ansi256, ansi16, unicode_mono, ascii",
    ),
    width: Optional[int] = typer.Option(
        None,
        "--width",
        help="Override detected terminal column width",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable branding metadata as JSON without decorative ANSI output",
    ),
) -> None:
    """Display the adaptive UTAVO terminal logo and version banner."""
    from .branding import VALID_COLOR_MODES, VALID_TIERS, render_logo_banner

    if color not in VALID_COLOR_MODES:
        raise typer.BadParameter(f"Invalid --color '{color}'. Expected one of: {', '.join(VALID_COLOR_MODES)}")
    if tier != "auto" and tier not in VALID_TIERS:
        raise typer.BadParameter(f"Invalid --tier '{tier}'. Expected 'auto' or one of: {', '.join(VALID_TIERS)}")

    rendered, meta = render_logo_banner(
        color_mode=color,
        force_ascii=ascii_only,
        requested_tier=tier,
        width=width,
    )
    if json_output:
        echo_json(meta)
        return
    typer.echo(rendered)
