"""Milestone 8 tests for evidence-backed read-only universal product onboarding."""

from pathlib import Path

from utavo.discovery.onboarding import inspect_project_for_onboarding
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database


def test_onboarding_detects_multi_domain_products_with_concrete_evidence(tmp_path: Path):
    # 1. CLI + HTTP API product
    api_dir = tmp_path / "orders_api"
    api_dir.mkdir()
    (api_dir / "pyproject.toml").write_text(
        '[project]\nname = "orders-api"\n[project.scripts]\norders = "orders:main"\n',
        encoding="utf-8",
    )
    (api_dir / "server.py").write_text(
        "import argparse\nfrom http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "p = argparse.ArgumentParser()\n"
        "class OrdersHandler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200)\n"
        "        self.end_headers()\n"
        "def run_server():\n"
        "    HTTPServer(('127.0.0.1', 8080), OrdersHandler).serve_forever()\n",
        encoding="utf-8",
    )
    rep_api = inspect_project_for_onboarding(api_dir)
    assert rep_api.auto_applied is False
    assert rep_api.requires_explicit_classification is True
    cats = {s.category for s in rep_api.suggestions}
    assert "networking.http_api" in cats
    assert "software.cli_application" in cats
    cli_s = [s for s in rep_api.suggestions if s.category == "software.cli_application"][0]
    assert cli_s.confidence == "high"
    assert len(cli_s.evidence) >= 2

    # 2. Relational DB + SQL schema
    db_dir = tmp_path / "ledger_db"
    db_dir.mkdir()
    (db_dir / "schema.sql").write_text("CREATE TABLE accounts (id INT PRIMARY KEY);\n", encoding="utf-8")
    (db_dir / "store.py").write_text("import sqlite3\nc = sqlite3.connect(':memory:')\n", encoding="utf-8")
    rep_db = inspect_project_for_onboarding(db_dir)
    assert any(s.category == "database.relational" and s.confidence == "high" for s in rep_db.suggestions)

    # 3. Misleading / comment-only structure produces ambiguous_or_insufficient=True (never guesses)
    misleading = tmp_path / "misleading_repo"
    misleading.mkdir()
    (misleading / "server.py").write_text("# placeholder file with no implementation\n", encoding="utf-8")
    (misleading / "README.md").write_text("This is an AI HTTP database desktop service!\n", encoding="utf-8")
    rep_mis = inspect_project_for_onboarding(misleading)
    assert rep_mis.ambiguous_or_insufficient is True
    assert rep_mis.suggestions == []

    # 3b. Unused HTTP server import alone must NOT trigger networking.http_api
    unused_http = tmp_path / "unused_http_repo"
    unused_http.mkdir()
    (unused_http / "server.py").write_text(
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n",
        encoding="utf-8",
    )
    rep_unused_http = inspect_project_for_onboarding(unused_http)
    assert "networking.http_api" not in {s.category for s in rep_unused_http.suggestions}

    # 4. Gateway & MCP read-only exposure
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    mcp = UtavoMcpServer(gw, allow_execution=False)
    mr = mcp.call_tool("suggest_product_onboarding", {"project_path": str(api_dir)})
    assert mr["isError"] is False
    assert mr["structuredContent"]["result"]["auto_applied"] is False
    assert len(mr["structuredContent"]["result"]["suggestions"]) >= 2
