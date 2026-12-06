"""Integration tests for Milestone 2: disposable loopback HTTP API services (conforming + defective) via AgentGateway & MCP."""

import http.server
import json
import shutil
import socket
import threading
from pathlib import Path

import pytest

from utavo.gateway.contracts import DetailLevel
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_disposable_http_server(mode: str = "ok"):
    store = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, code: int, payload: bytes, ctype: str = "application/json", headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path == "/health":
                if mode == "external_redirect":
                    self._send(302, b"", headers={"Location": "https://example.com/redirect"})
                    return
                self._send(200, json.dumps({"status": "ok"}).encode())
                return
            if self.path == "/items":
                if mode == "bad_body":
                    self._send(200, b"NOT_JSON", ctype="text/plain")
                    return
                self._send(200, json.dumps({"items": store}).encode())
                return
            self._send(404, json.dumps({"error": "not_found"}).encode())

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.path == "/items":
                if mode == "accept_invalid":
                    self._send(200, json.dumps({"ok": True}).encode())
                    return
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send(400, json.dumps({"error": "invalid_json"}).encode())
                    return
                if not isinstance(data, dict) or "id" not in data or "value" not in data:
                    self._send(422, json.dumps({"error": "missing_fields"}).encode())
                    return
                if mode != "lose_state":
                    store.append(data)
                self._send(201, json.dumps(data).encode())
                return
            self._send(404, json.dumps({"error": "not_found"}).encode())

    port = _free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}"


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_http_api_positive_defective_and_mcp_discovery(tmp_path: Path):
    proj_dir = tmp_path / "http_prod"
    proj_dir.mkdir()
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="demo-http-api", path=proj_dir)

    # 1. Conforming loopback HTTP API qualifies & is accepted
    srv_ok, url_ok = _start_disposable_http_server("ok")
    try:
        gw.qualification_service.classify_project(
            proj.id,
            domains=["networking"],
            categories=["networking.http_api"],
            contract={"http_binding": {"base_url": url_ok, "health_path": "/health", "items_path": "/items"}},
        )
        p = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
        ex = gw.execute_approved_plan(str(proj.id), plan_id=p.plan_id, approved=True, detail=DetailLevel.COMPACT)
        assert ex.ok and ex.result["overall_verdict"] == "accepted"
    finally:
        srv_ok.shutdown()
        srv_ok.server_close()

    # 2. Defective HTTP API (loses state on POST) fails & AgentGateway/MCP retrieves failure
    srv_bad, url_bad = _start_disposable_http_server("lose_state")
    try:
        gw.qualification_service.classify_project(
            proj.id,
            domains=["networking"],
            categories=["networking.http_api"],
            contract={"http_binding": {"base_url": url_bad, "health_path": "/health", "items_path": "/items"}},
        )
        p2 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
        ex2 = gw.execute_approved_plan(str(proj.id), plan_id=p2.plan_id, approved=True, detail=DetailLevel.COMPACT)
        assert ex2.ok and ex2.result["overall_verdict"] == "not_accepted"
        fails = gw.get_failures(ex2.run_id)
        assert any(f["requirement_id"] == "http.api.state_consistency" for f in fails.result["failures"])

        # MCP can discover networking.http_api profile and inspect failures
        mcp = UtavoMcpServer(gw, allow_execution=False)
        cat_r = mcp.call_tool("search_catalog", {"domain": "networking"})
        assert cat_r["isError"] is False
        assert cat_r["structuredContent"]["result"]["profiles"][0]["id"] == "networking.http_api"
        fail_r = mcp.call_tool("get_failures", {"run_id": ex2.run_id})
        assert fail_r["isError"] is False and fail_r["structuredContent"]["result"]["total_failures"] == 1
    finally:
        srv_bad.shutdown()
        srv_bad.server_close()

    # 3. Non-loopback destination is strictly blocked
    gw.qualification_service.classify_project(
        proj.id,
        domains=["networking"],
        categories=["networking.http_api"],
        contract={"http_binding": {"base_url": "https://example.com"}},
    )
    p3 = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex3 = gw.execute_approved_plan(str(proj.id), plan_id=p3.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex3.ok and ex3.result["overall_verdict"] == "blocked"
