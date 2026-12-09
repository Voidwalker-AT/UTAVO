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


_ensure_utf8_stdio()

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


@app.command()
def doctor(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON diagnostics"),
) -> None:
    """Verify UTAVO installation, SQLite database, central catalog, and ULVO runtime availability."""
    import json as _json
    import os as _os
    import shutil as _shutil
    import subprocess as _subprocess
    import sys as _sys
    from ..catalog.loader import load_default_catalog

    db: Database = ctx.obj["db"]
    checks = []

    py_ok = _sys.version_info >= (3, 12)
    checks.append({
        "name": "python_version",
        "ok": py_ok,
        "detail": f"{_sys.version_info.major}.{_sys.version_info.minor}.{_sys.version_info.micro}",
    })

    db_ok = db.db_path.parent.exists()
    checks.append({"name": "database_ready", "ok": db_ok, "detail": str(db.db_path)})

    try:
        cat = load_default_catalog()
        cat_ok = len(cat.profiles) > 0 and len(cat.requirements) > 0
        cat_detail = f"catalog v{getattr(cat, 'version', '1.0.0')}: {len(cat.profiles)} profiles, {len(cat.requirements)} requirements"
    except Exception as exc:
        cat_ok = False
        cat_detail = str(exc)
    checks.append({"name": "central_catalog", "ok": cat_ok, "detail": cat_detail})

    ulvo_exe = _os.environ.get("UTAVO_CANDIDATE_ULVO") or _shutil.which("ulvo")
    ulvo_ok = False
    ulvo_detail = "ULVO executable not found on PATH or UTAVO_CANDIDATE_ULVO"
    if ulvo_exe and Path(ulvo_exe).is_file():
        try:
            r = _subprocess.run([ulvo_exe, "--version"], capture_output=True, text=True, timeout=10)
            ulvo_ok = r.returncode == 0
            ulvo_detail = f"{ulvo_exe} ({r.stdout.strip()})" if ulvo_ok else f"{ulvo_exe} exited {r.returncode}"
        except Exception as exc:
            ulvo_detail = f"{ulvo_exe}: {exc}"
    checks.append({"name": "ulvo_runtime", "ok": ulvo_ok, "detail": ulvo_detail})

    overall_ok = all(c["ok"] for c in checks)
    payload = {
        "ok": overall_ok,
        "utavo_version": __version__,
        "checks": checks,
    }
    if json_output:
        typer.echo(_json.dumps(payload, indent=2))
    else:
        typer.echo(f"UTAVO Doctor (v{__version__}) - {'HEALTHY' if overall_ok else 'ISSUES DETECTED'}")
        for c in checks:
            mark = "OK" if c["ok"] else "FAIL"
            typer.echo(f"  [{mark}] {c['name']}: {c['detail']}")
    if not overall_ok:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
