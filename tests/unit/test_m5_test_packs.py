"""Milestone 5 unit & integration tests for reusable specialized test-pack authoring."""

import json
from pathlib import Path

import pytest

from utavo.catalog.loader import load_default_catalog
from utavo.catalog.packs import (
    load_pack,
    merge_pack_into_catalog,
    preview_pack_applicability,
    self_verify_pack,
    validate_pack,
)
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database


def _valid_pack_dict() -> dict:
    return {
        "pack_id": "pack.http_security_baseline",
        "version": "1.0.0",
        "title": "Reusable HTTP Security & Health Pack",
        "description": "Specialized reusable pack applicable across HTTP API products.",
        "domains": ["networking"],
        "categories": ["networking.http_api"],
        "requirements": [
            {
                "id": "pack.http.security_headers_present",
                "version": "1.0.0",
                "level": "L2",
                "title": "Security headers present on HTTP responses",
                "description": "Verifies X-Content-Type-Options or security metadata.",
                "mandatory": False,
                "domains": ["networking"],
                "categories": ["networking.http_api"],
                "capabilities": [],
                "check_kind": "pack.custom.security_headers",
                "acceptance_criteria": "Security header present.",
                "adapter_type": "ulvo_http_api",
                "conflicts_with": [],
            }
        ],
        "profiles": [
            {
                "id": "networking.http_api.hardened",
                "version": "1.0.0",
                "domain": "networking",
                "category": "networking.http_api",
                "title": "Hardened HTTP API Profile",
                "description": "Adds security header check on top of central HTTP requirements.",
                "mandatory_requirement_ids": [
                    "universal.ulvo_runtime_resolvable",
                    "pack.http.security_headers_present",
                ],
                "prerequisite_requirement_ids": ["universal.ulvo_runtime_resolvable"],
                "optional_requirement_ids": [],
                "capability_requirement_ids": {},
                "required_contract_fields": ["http_binding"],
            }
        ],
        "self_checks": [
            {
                "case_id": "pos_1",
                "requirement_id": "pack.http.security_headers_present",
                "check_kind": "pack.custom.security_headers",
                "observed": {"ok": True, "message": "Headers present"},
                "expected_verdict": "passed",
            },
            {
                "case_id": "neg_1",
                "requirement_id": "pack.http.security_headers_present",
                "check_kind": "pack.custom.security_headers",
                "observed": {"ok": False, "error": "Missing X-Content-Type-Options"},
                "expected_verdict": "failed",
            },
        ],
    }


def test_valid_pack_validates_self_verifies_merges_and_previews_across_products(tmp_path: Path):
    pack_file = tmp_path / "http_pack.json"
    pack_file.write_text(json.dumps(_valid_pack_dict(), indent=2), encoding="utf-8")

    pack = load_pack(pack_file)
    base = load_default_catalog()

    vrep = validate_pack(pack, base_catalog=base)
    assert vrep.valid is True
    assert vrep.errors == []
    assert vrep.requirement_count == 1
    assert vrep.profile_count == 1

    srep = self_verify_pack(pack)
    assert srep.passed is True
    assert srep.has_positive_case is True
    assert srep.has_negative_case is True
    assert srep.passed_cases == 2

    merged = merge_pack_into_catalog(pack, base_catalog=base)
    assert "pack.http.security_headers_present" in merged.requirements
    assert "networking.http_api.hardened" in merged.profiles
    # Original mandatory central requirements remain intact
    assert merged.requirements["universal.ulvo_runtime_resolvable"].mandatory is True

    # Reusable across 2+ products
    preview = preview_pack_applicability(
        pack,
        [
            {"project_id": "p1", "name": "orders-api", "domains": ["networking"], "categories": ["networking.http_api"]},
            {"project_id": "p2", "name": "billing-api", "domains": ["networking"], "categories": ["networking.http_api"]},
            {"project_id": "p3", "name": "cli-tool", "domains": ["software"], "categories": ["software.cli_application"]},
        ],
    )
    assert preview["matched_product_count"] == 2
    assert {m["name"] for m in preview["matches"]} == {"orders-api", "billing-api"}

    # Gateway & MCP read-only exposure
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    mcp = UtavoMcpServer(gw, allow_execution=False)
    mv = mcp.call_tool("validate_test_pack", {"pack_path": str(pack_file)})
    assert mv["isError"] is False and mv["structuredContent"]["result"]["valid"] is True
    ms = mcp.call_tool("self_verify_test_pack", {"pack_path": str(pack_file)})
    assert ms["isError"] is False and ms["structuredContent"]["result"]["passed"] is True


def test_pack_cannot_override_mandatory_central_requirements_or_use_unknown_refs(tmp_path: Path):
    base = load_default_catalog()

    # 1. Attempting to override mandatory central requirement is rejected
    bad1 = _valid_pack_dict()
    bad1["requirements"][0]["id"] = "universal.ulvo_runtime_resolvable"
    bad1["requirements"][0]["mandatory"] = False
    p1 = tmp_path / "override.json"
    p1.write_text(json.dumps(bad1), encoding="utf-8")
    r1 = validate_pack(load_pack(p1), base_catalog=base)
    assert r1.valid is False
    assert any("cannot override" in e.lower() for e in r1.errors)
    with pytest.raises(ValueError):
        merge_pack_into_catalog(load_pack(p1), base_catalog=base)

    # 2. Unknown adapter & dangling requirement reference rejected
    bad2 = _valid_pack_dict()
    bad2["requirements"][0]["adapter_type"] = "nonexistent_adapter"
    bad2["profiles"][0]["mandatory_requirement_ids"].append("missing.req.id")
    p2 = tmp_path / "bad_refs.json"
    p2.write_text(json.dumps(bad2), encoding="utf-8")
    r2 = validate_pack(load_pack(p2), base_catalog=base)
    assert r2.valid is False
    assert any("unsupported adapter_type" in e for e in r2.errors)
    assert any("unknown requirement ID" in e for e in r2.errors)


def test_approved_pack_binds_to_qualification_plan_and_invalidates_on_change(tmp_path: Path):
    pack_dict = _valid_pack_dict()
    pack_file = tmp_path / "prod_pack.json"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")

    proj_dir = tmp_path / "api_proj"
    proj_dir.mkdir()
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="pack-bound-api", path=proj_dir)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["networking"],
        categories=["networking.http_api"],
        contract={"http_binding": {"base_url": "http://127.0.0.1:9999"}},
    )

    plan_base = gw.qualification_service.resolve_plan(proj.id)
    plan_with_pack = gw.qualification_service.resolve_plan(proj.id, pack_paths=[str(pack_file)])
    assert plan_with_pack.catalog_hash != plan_base.catalog_hash
    assert plan_with_pack.plan_id != plan_base.plan_id

    # Modifying pack content changes content_hash & invalidates old approval plan_id (fails closed)
    pack_dict["description"] = "Modified pack description"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")
    plan_modified = gw.qualification_service.resolve_plan(proj.id, pack_paths=[str(pack_file)])
    assert plan_modified.plan_id != plan_with_pack.plan_id

    qrun_stale = gw.qualification_service.execute_qualification(
        proj.id,
        approved=True,
        expected_plan_id=plan_with_pack.plan_id,
        pack_paths=[str(pack_file)],
    )
    assert qrun_stale.verdict.value == "blocked"
