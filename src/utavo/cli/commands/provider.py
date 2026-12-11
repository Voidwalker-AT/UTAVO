"""CLI commands for inspecting and configuring UTAVO execution providers."""

import json
from pathlib import Path
from typing import Optional

import typer

from ...execution.providers import (
    ExecutionMode,
    ProviderUnavailableError,
    detect_ulvo_provider,
    discover_project_environments,
    discover_runtimes,
    resolve_execution_mode,
    save_global_provider_setting,
    select_execution_provider,
)

provider_app = typer.Typer(
    name="provider",
    help="Inspect execution providers (native / optional ULVO), runtimes, and project environments",
    no_args_is_help=True,
)


@provider_app.command("status")
def provider_status(
    project: Optional[Path] = typer.Option(None, "--project", "-p", help="Optional project directory to evaluate provider selection"),
    mode: Optional[str] = typer.Option(None, "--provider", help="Override mode to test: auto | native | ulvo"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Emit machine-readable JSON"),
) -> None:
    """Show active execution provider selection, precedence, and optional ULVO availability."""
    resolved_mode, source = resolve_execution_mode(invocation_mode=mode, project_root=project)
    ulvo_probe = detect_ulvo_provider()
    selection_data = None
    error_reason = None
    try:
        provider, selection = select_execution_provider(
            mode=mode,
            project_root=project,
            require_ulvo_manifest=bool(project),
        )
        selection_data = selection.model_dump(mode="json")
        caps = provider.capabilities()
    except ProviderUnavailableError as exc:
        error_reason = str(exc)
        caps = {}

    payload = {
        "ok": error_reason is None,
        "requested_mode": resolved_mode.value,
        "precedence_source": source,
        "selection": selection_data,
        "capabilities": caps,
        "ulvo": ulvo_probe.model_dump(mode="json"),
        "error": error_reason,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        typer.echo(f"UTAVO Execution Provider Status (mode={resolved_mode.value}, source={source})")
        if selection_data:
            typer.echo(f"  Active Provider: {selection_data['selected_provider']}")
            typer.echo(f"  Reason: {selection_data['selection_reason']}")
        else:
            typer.echo(f"  ERROR: {error_reason}")
        typer.echo(f"  Native Provider: available")
        ulvo_status = f"available ({ulvo_probe.version})" if ulvo_probe.available else "not installed (optional)"
        typer.echo(f"  ULVO Provider: {ulvo_status}")
    if error_reason is not None:
        raise typer.Exit(code=1)


@provider_app.command("runtimes")
def provider_runtimes(
    json_output: bool = typer.Option(False, "--json", "-j", help="Emit machine-readable JSON"),
) -> None:
    """Discover installed local language runtimes and toolchains (read-only)."""
    entries = discover_runtimes(include_versions=True)
    if json_output:
        typer.echo(json.dumps([e.model_dump(mode="json") for e in entries], indent=2, ensure_ascii=True))
        return
    typer.echo("Discovered Local Runtimes (read-only):")
    for e in entries:
        mark = "OK" if e.available else "--"
        ver = f" ({e.version})" if e.version else ""
        exe = f" -> {e.executable}" if e.executable else ""
        typer.echo(f"  [{mark}] {e.ecosystem}/{e.tool}{ver}{exe}")


@provider_app.command("envs")
def provider_envs(
    project: Path = typer.Argument(Path("."), help="Project directory to inspect read-only"),
    python_exe: Optional[str] = typer.Option(None, "--python", help="Optional explicit Python interpreter path"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Emit machine-readable JSON"),
) -> None:
    """Discover existing project environments and dependency manifests without modifying anything."""
    entries = discover_project_environments(project, explicit_python=python_exe)
    if json_output:
        typer.echo(json.dumps([e.model_dump(mode="json") for e in entries], indent=2, ensure_ascii=True))
        return
    typer.echo(f"Discovered Project Environments in {project.resolve()}:")
    if not entries:
        typer.echo("  (no project environments or manifests detected)")
        return
    for e in entries:
        typer.echo(
            f"  - [{e.status.value}] {e.ecosystem}/{e.kind} ownership={e.ownership} "
            f"path={e.path} manifests={','.join(e.manifests) or 'none'}"
        )


@provider_app.command("set-default")
def provider_set_default(
    mode: str = typer.Argument(..., help="Default execution provider mode: auto | native | ulvo"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Emit machine-readable JSON"),
) -> None:
    """Persist the global default execution provider mode in user settings."""
    try:
        parsed = ExecutionMode(mode.strip().lower())
    except ValueError as exc:
        typer.echo(f"Invalid provider mode '{mode}'; expected auto, native, or ulvo.", err=True)
        raise typer.Exit(code=1) from exc
    settings_path = save_global_provider_setting(parsed)
    payload = {"ok": True, "default_provider": parsed.value, "settings_path": str(settings_path)}
    if json_output:
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        typer.echo(f"Saved default execution provider '{parsed.value}' to {settings_path}")
