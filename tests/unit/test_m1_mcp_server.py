"""Unit tests for UTAVO Milestone 1: local stdio MCP server protocol, schemas, and authority boundary."""

import io
import json
from pathlib import Path

from utavo.gateway.service import AgentGateway
from utavo.mcp.server import MCP_PROTOCOL_VERSION, UtavoMcpServer
from utavo.persistence.database import Database


def test_mcp_initialize_tools_list_malformed_and_readonly_authority(tmp_path: Path):
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj_dir = tmp_path / "p"
    proj_dir.mkdir()
    proj = gw.project_service.register(name="mcp-demo", path=proj_dir)

    # Default allow_execution=False (read-only + planning mode)
    srv = UtavoMcpServer(gw, allow_execution=False)

    # 1. Initialize
    init_resp = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert init_resp["result"]["serverInfo"]["name"] == "utavo-mcp"

    # 2. Notification produces no stdout frame
    assert srv.handle_message(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})) is None

    # 3. tools/list has machine-readable inputSchema for all 14 tools
    list_resp = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
    tools = list_resp["result"]["tools"]
    names = {t["name"] for t in tools}
    assert len(tools) >= 14
    assert {"discover_capabilities", "find_project", "resolve_verification_plan", "execute_approved_plan", "compare_runs", "execute_retest"} <= names
    for t in tools:
        assert t["inputSchema"]["type"] == "object"

    # 4. Read-only tool works
    fp = srv.handle_message(json.dumps({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "find_project", "arguments": {"query": "mcp-demo"}},
    }))
    assert fp["result"]["isError"] is False
    assert fp["result"]["structuredContent"]["result"]["total_matches"] == 1

    # 5. Authority boundary: even with approved=True, execution is blocked when allow_execution=False
    ex = srv.handle_message(json.dumps({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {
            "name": "execute_approved_plan",
            "arguments": {"project_id": str(proj.id), "plan_id": "any", "approved": True},
        },
    }))
    assert ex["result"]["isError"] is True
    assert ex["result"]["structuredContent"]["error_code"] == "approval_required"

    # 6. Malformed JSON, unknown method, unknown tool, invalid args
    bad_json = srv.handle_message("{not-json")
    assert bad_json["error"]["code"] == -32700
    unk_meth = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}))
    assert unk_meth["error"]["code"] == -32601
    unk_tool = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "no_such_tool"}}))
    assert unk_tool["result"]["isError"] is True
    assert unk_tool["result"]["structuredContent"]["error_code"] == "unsupported_operation"
    bad_args = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "inspect_project", "arguments": {}}}))
    assert bad_args["result"]["isError"] is True
    assert bad_args["result"]["structuredContent"]["error_code"] == "invalid_input"

    # 7. Stdio loop processes multiple frames and exits cleanly on EOF
    in_buf = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
    )
    out_buf = io.StringIO()
    srv.serve_stdio(stdin=in_buf, stdout=out_buf)
    lines = [l for l in out_buf.getvalue().splitlines() if l.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["id"] == 10
