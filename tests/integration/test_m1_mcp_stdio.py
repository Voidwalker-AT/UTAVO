"""Integration test: real subprocess stdio MCP client driving full verification workflow."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_real_stdio_mcp_subprocess_end_to_end_cli_workflow(tmp_path: Path):
    proj_root = tmp_path / "mcp_cli_ws"
    (proj_root / ".ulvo").mkdir(parents=True)
    (proj_root / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\n[project]\nname = "mcp_cli_ws"\nversion = "0.1.0"\necosystem = "python"\n'
        '[runtimes]\npython = ">=3.12"\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
        encoding="utf-8",
    )
    (proj_root / "pyproject.toml").write_text(
        '[project]\nname = "mcp_cli_ws"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = []\n',
        encoding="utf-8",
    )
    (proj_root / "app.py").write_text(
        "import sys\na=sys.argv[1:]\n"
        "if '--help' in a: print('Usage: app\\n  --version\\n  --help'); sys.exit(0)\n"
        "if '--version' in a: print('app 1.0.0'); sys.exit(0)\n"
        "print('bad flag', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "utavo.db"
    db = Database(db_path)
    ps = ProjectService(db)
    qs = QualificationService(db)
    proj = ps.register(name="mcp-cli-app", path=proj_root)
    qs.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python",
            "benign_args": ["app.py", "--version"],
            "help_args": ["app.py", "--help"],
            "invalid_args": ["app.py", "--bogus"],
        },
    )

    # Spawn real `python -m utavo --db-path <db> mcp serve --allow-execution` subprocess
    proc = subprocess.Popen(
        [sys.executable, "-m", "utavo", "--db-path", str(db_path), "mcp", "serve", "--allow-execution"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(msg: dict) -> dict:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"EOF from MCP server; stderr={proc.stderr.read() if proc.stderr else ''}"
        return json.loads(line)

    try:
        r_init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r_init["result"]["serverInfo"]["name"] == "utavo-mcp"

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()

        r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert len(r_tools["result"]["tools"]) >= 14

        r_plan = rpc({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "resolve_verification_plan", "arguments": {"project_id": str(proj.id), "detail": "compact"}},
        })
        plan_id = r_plan["result"]["structuredContent"]["plan_id"]
        assert plan_id

        # Unapproved execution rejected even with --allow-execution
        r_unapp = rpc({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "execute_approved_plan", "arguments": {"project_id": str(proj.id), "plan_id": plan_id, "approved": False}},
        })
        assert r_unapp["result"]["isError"] is True
        assert r_unapp["result"]["structuredContent"]["error_code"] == "approval_required"

        # Approved execution succeeds
        r_exec = rpc({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "execute_approved_plan", "arguments": {"project_id": str(proj.id), "plan_id": plan_id, "approved": True, "detail": "compact"}},
        })
        assert r_exec["result"]["isError"] is False
        assert r_exec["result"]["structuredContent"]["result"]["overall_verdict"] == "accepted"

        # Clean EOF shutdown
        proc.stdin.close()
        rc = proc.wait(timeout=15)
        assert rc == 0
    finally:
        if proc.poll() is None:
            proc.terminate()
