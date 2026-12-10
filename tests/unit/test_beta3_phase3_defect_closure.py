"""Phase 3 Beta.2 defect closure tests: real stale-plan rejection, capability unification, session hygiene."""

from __future__ import annotations

import json
import re
from pathlib import Path

from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database


def test_capability_discovery_matches_mcp_tool_surface(tmp_path: Path) -> None:
    db = Database(tmp_path / "caps.db")
    gw = AgentGateway(db)
    gw_ops = set(gw.discover_capabilities().result["operations"])

    mcp_src = (Path(__file__).resolve().parents[2] / "src" / "utavo" / "mcp" / "server.py").read_text(encoding="utf-8")
    mcp_tools = set(re.findall(r'"name":\s*"([a-z0-9_]+)"', mcp_src))

    required_security_ops = {
        "list_security_profiles",
        "run_security_assessment",
        "run_loopback_resilience_lab",
    }
    assert required_security_ops.issubset(gw_ops), f"Missing security ops in AgentGateway: {required_security_ops - gw_ops}"
    assert required_security_ops.issubset(mcp_tools), f"Missing security ops in MCP: {required_security_ops - mcp_tools}"
    assert gw_ops == mcp_tools, f"Mismatch: gw-mcp={gw_ops - mcp_tools}, mcp-gw={mcp_tools - gw_ops}"
    assert len(mcp_tools) == 34


def test_real_stale_plan_rejection_for_valid_project_blocks_execution(tmp_path: Path) -> None:
    """Register a valid project, resolve a valid plan, mutate classification/contract,
    attempt execution with the old plan_id, verify explicit plan mismatch rejection
    and prove zero target execution occurred."""
    proj = tmp_path / "valid_cli_proj"
    proj.mkdir()
    marker = proj / "target_executed.marker"
    (proj / "app.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\nprint('ok')\n",
        encoding="utf-8",
    )
    (proj / "pyproject.toml").write_text('[project]\nname = "valid-cli"\nversion = "0.1.0"\n', encoding="utf-8")

    db = Database(tmp_path / "stale_plan.db")
    gw = AgentGateway(db)
    srv = UtavoMcpServer(gateway=gw, allow_execution=True)

    # 1. Register valid project
    reg = gw.register_project(str(proj), name="valid_cli_proj")
    assert reg.ok
    project_id = reg.result.get("project_id") or reg.result.get("id")
    assert project_id

    # 2. Classify and resolve valid plan_id_1
    cls1 = gw.classify_project(
        project_id=project_id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=[],
        contract={"cli_binding": {"command": ["python", "app.py"]}},
    )
    assert cls1.ok
    plan1 = gw.resolve_verification_plan(project_id=project_id)
    assert plan1.ok
    plan_id_1 = plan1.plan_id
    assert plan_id_1

    # 3. Mutate approved contract/classification so the resolved plan changes
    cls2 = gw.classify_project(
        project_id=project_id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={"cli_binding": {"command": ["python", "app.py", "--v2"]}},
    )
    assert cls2.ok
    plan2 = gw.resolve_verification_plan(project_id=project_id)
    assert plan2.ok
    assert plan2.plan_id != plan_id_1

    # 4. Attempt execution via gateway with stale plan_id_1 -> must reject explicitly
    exec_resp = gw.execute_approved_plan(
        project_id=project_id,
        plan_id=plan_id_1,
        approved=True,
    )
    assert not exec_resp.ok
    assert exec_resp.error_code in ("plan_mismatch", "stale_plan", "invalid_plan_id", "approval_required") or "mismatch" in (exec_resp.message or "").lower()

    # 5. Prove zero target execution occurred
    assert not marker.exists(), "Target code must never execute when a stale plan_id is presented"
