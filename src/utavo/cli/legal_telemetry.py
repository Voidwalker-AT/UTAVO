"""CLI commands for UTAVO legal documents (`utavo legal ...`) and optional telemetry (`utavo telemetry ...`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from .. import __version__
from ..telemetry import (
    TelemetryLevel,
    clear_queue,
    export_manual_bundle,
    preview_queue,
    set_telemetry_level,
    telemetry_status,
)

legal_app = typer.Typer(help="View UTAVO open-source licence, Terms of Use, and Privacy Policy offline")
telemetry_app = typer.Typer(help="Manage optional privacy-preserving diagnostic reporting (disabled by default)")

_LEGAL_DIR = Path(__file__).resolve().parent.parent / "resources" / "legal"


def _read_legal(filename: str) -> str:
    p = _LEGAL_DIR / filename
    if p.exists():
        return p.read_text(encoding="utf-8")
    fallback = Path(__file__).resolve().parents[3] / filename
    if fallback.exists():
        return fallback.read_text(encoding="utf-8")
    raise typer.BadParameter(f"Legal document not found: {filename}")


def _emit_doc(doc_name: str, as_json: bool) -> None:
    content = _read_legal(doc_name)
    if as_json:
        typer.echo(json.dumps({"product": "utavo", "document": doc_name, "content": content}, indent=2))
    else:
        typer.echo(content)


@legal_app.command("license")
def legal_license(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Display the MIT License."""
    _emit_doc("LICENSE", json_output)


@legal_app.command("terms")
def legal_terms(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Display UTAVO Terms of Use."""
    _emit_doc("TERMS_OF_USE.md", json_output)


@legal_app.command("privacy")
def legal_privacy(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Display UTAVO Privacy Policy."""
    _emit_doc("PRIVACY_POLICY.md", json_output)


@telemetry_app.command("status")
def tel_status(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Show current diagnostic reporting status and local queue size."""
    st = telemetry_status()
    if json_output:
        typer.echo(json.dumps(st, indent=2))
    else:
        typer.echo(
            f"UTAVO Telemetry: {st['level']} (effective_enabled={st['effective_enabled']}, "
            f"policy={st['policy_version']}, queued={st['queued_event_count']}, "
            f"bytes={st['queue_bytes']}/{st['max_queue_bytes']}, endpoint_configured={st['endpoint_configured']})"
        )


@telemetry_app.command("enable")
def tel_enable(
    level: str = typer.Option(..., "--level", help="Reporting level: basic or extended"),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """Explicitly opt in to optional diagnostic reporting (basic or extended)."""
    lvl = level.strip().lower()
    if lvl not in ("basic", "extended"):
        typer.echo("Invalid telemetry level; expected 'basic' or 'extended'.", err=True)
        raise typer.Exit(code=2)
    pol = set_telemetry_level(TelemetryLevel(lvl))
    if json_output:
        typer.echo(pol.model_dump_json(indent=2))
    else:
        typer.echo(f"UTAVO optional diagnostic reporting enabled at level '{pol.level.value}' (policy {pol.policy_version}).")


@telemetry_app.command("disable")
def tel_disable(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Disable optional diagnostic reporting and clear unsent local events."""
    pol = set_telemetry_level(TelemetryLevel.OFF)
    if json_output:
        typer.echo(pol.model_dump_json(indent=2))
    else:
        typer.echo("UTAVO optional diagnostic reporting disabled and unsent local queue cleared.")


@telemetry_app.command("preview")
def tel_preview(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Preview sanitized local queued events."""
    evs = preview_queue()
    if json_output:
        typer.echo(json.dumps(evs, indent=2))
    elif not evs:
        typer.echo("No unsent diagnostic events queued.")
    else:
        for ev in evs:
            typer.echo(f"- {ev.get('event')} [{ev.get('product_version')}] outcome={ev.get('outcome')}")


@telemetry_app.command("export")
def tel_export(
    output: Optional[Path] = typer.Option(None, "--output", help="Optional output JSON file path"),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """Export a sanitized local diagnostic bundle without transmitting it."""
    bundle = export_manual_bundle(__version__)
    rendered = json.dumps(bundle, indent=2)
    if output is not None:
        output.write_text(rendered, encoding="utf-8")
        if json_output:
            typer.echo(json.dumps({"exported_path": str(output), "bundle_sha256": bundle["bundle_sha256"], "transmitted": False}, indent=2))
        else:
            typer.echo(f"Exported local diagnostic bundle to {output} (SHA-256: {bundle['bundle_sha256']}, transmitted=false).")
    else:
        typer.echo(rendered)


@telemetry_app.command("clear")
def tel_clear(json_output: bool = typer.Option(False, "--json", help="Emit JSON output")) -> None:
    """Clear all unsent local diagnostic events."""
    cleared = clear_queue()
    if json_output:
        typer.echo(json.dumps({"cleared_events": cleared}, indent=2))
    else:
        typer.echo(f"Cleared {cleared} queued diagnostic event(s).")
