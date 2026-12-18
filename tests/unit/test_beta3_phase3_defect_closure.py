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
    from utavo.gateway.contracts import OPERATION_SCHEMAS
    from utavo.mcp.server import UtavoMcpServer, _tool_definitions

    expected_dogfood_ops = {
        "dogfood_capabilities", "dogfood_providers", "dogfood_validate_scenario",
        "dogfood_register_scenario", "dogfood_list_scenarios", "dogfood_show_scenario",
        "dogfood_approve_scenario", "dogfood_run_scenario", "dogfood_cancel_run",
        "dogfood_list_runs", "dogfood_show_run", "dogfood_get_evidence",
        "dogfood_compare_runs",
    }
    expected_telemetry_ops = {"get_telemetry_status", "export_diagnostic_bundle_preview"}

    tool_defs = _tool_definitions()
    tool_names_list = [t["name"] for t in tool_defs]
    assert len(tool_names_list) == len(set(tool_names_list)), "Duplicate MCP tool definitions detected"
    schema_ops = set(OPERATION_SCHEMAS.keys())

    assert required_security_ops.issubset(gw_ops), f"Missing security ops in AgentGateway: {required_security_ops - gw_ops}"
    assert required_security_ops.issubset(mcp_tools), f"Missing security ops in MCP: {required_security_ops - mcp_tools}"
    assert expected_dogfood_ops.issubset(gw_ops), f"Missing dogfood ops in AgentGateway: {expected_dogfood_ops - gw_ops}"
    assert expected_telemetry_ops.issubset(gw_ops), f"Missing telemetry ops in AgentGateway: {expected_telemetry_ops - gw_ops}"
    assert gw_ops == mcp_tools == schema_ops, (
        f"Parity mismatch: gw-mcp={gw_ops - mcp_tools}, mcp-gw={mcp_tools - gw_ops}, "
        f"gw-schemas={gw_ops - schema_ops}, schemas-gw={schema_ops - gw_ops}"
    )
    from utavo.gateway.contracts import OPERATION_SCHEMAS
    assert mcp_tools == set(OPERATION_SCHEMAS.keys())
    assert {'dogfood_run_status', 'dogfood_list_active_runs', 'dogfood_reattach_run', 'dogfood_reconcile_run'}.issubset(mcp_tools)

    # Explicit 56-operation baseline contract so silent removal across all interfaces fails
    expected_all_58 = {
        'approve_custom_test',
        'classify_project',
        'compare_runs',
        'compare_workbench_runs',
        'create_custom_test',
        'create_module',
        'discover_architecture',
        'discover_capabilities',
        'discover_environments',
        'dogfood_approve_scenario',
        'dogfood_cancel_run',
        'dogfood_capabilities',
        'dogfood_audit_run',
        'dogfood_compare_runs',
        'dogfood_get_evidence',
        'dogfood_get_timeline',
        'dogfood_list_runs',
        'dogfood_list_scenarios',
        'dogfood_providers',
        'dogfood_register_scenario',
        'dogfood_run_scenario',
        'dogfood_show_run',
        'dogfood_show_scenario',
        'dogfood_list_active_runs',
        'dogfood_reattach_run',
        'dogfood_reconcile_run',
        'dogfood_run_status',
        'dogfood_validate_scenario',
        'execute_approved_plan',
        'execute_custom_test',
        'execute_retest',
        'execute_scoped_plan',
        'export_diagnostic_bundle_preview',
        'find_project',
        'generate_improvement_backlog',
        'get_architecture',
        'get_automation_policy',
        'get_evidence',
        'get_failures',
        'get_run',
        'get_telemetry_status',
        'get_verification_report',
        'get_verification_status',
        'get_workbench_run',
        'inspect_plan',
        'inspect_project',
        'inspect_providers',
        'list_security_profiles',
        'list_workbench_runs',
        'register_project',
        'release_approve_plan',
        'release_audit_run',
        'release_cancel_run',
        'release_export_evidence',
        'release_get_timeline',
        'release_inspect_workflows',
        'release_list_active_runs',
        'release_preflight_plan',
        'release_reattach_run',
        'release_reconcile_run',
        'release_resolve_plan',
        'release_run_plan',
        'release_run_status',
        'release_show_plan',
        'release_validate_profile',
        'resolve_retest_plan',
        'resolve_scoped_plan',
        'resolve_verification_plan',
        'run_loopback_resilience_lab',
        'run_security_assessment',
        'search_catalog',
        'self_verify_test_pack',
        'set_automation_policy',
        'suggest_product_onboarding',
        'validate_custom_test',
        'validate_test_pack',
        'verify_agent_claim',
    }
    assert len(expected_all_58) == 77
    assert gw_ops == expected_all_58, f"Baseline mismatch: extra={gw_ops - expected_all_58}, missing={expected_all_58 - gw_ops}"

    # Read-only MCP mode must not acquire execution authority for Dogfood mutating/execution ops
    ro_server = UtavoMcpServer(gateway=gw, allow_execution=False)
    for blocked_tool in ("dogfood_register_scenario", "dogfood_approve_scenario", "dogfood_run_scenario", "dogfood_cancel_run"):
        raw_resp = ro_server.handle_message(json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": blocked_tool, "arguments": {}},
        }))
        assert raw_resp is not None
        resp = raw_resp if isinstance(raw_resp, dict) else json.loads(raw_resp)
        assert resp.get("result", {}).get("isError") is True or "error" in resp, f"Expected error for {blocked_tool}: {resp}"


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
