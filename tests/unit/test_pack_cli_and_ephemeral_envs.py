"""Tests for --pack CLI/Gateway integration and ephemeral ULVO environment lifecycle."""

import json
import tempfile
from pathlib import Path

from typer.testing import CliRunner

from utavo.cli.main import app
from utavo.execution.ulvo_runner import ulvo_keep_env_flags
from utavo.gateway.service import AgentGateway
from utavo.persistence.database import Database


def _valid_pack_dict() -> dict:
    return {
        "pack_id": "pack.cli_http_baseline",
        "version": "1.0.0",
        "title": "CLI Test Specialized Pack",
        "description": "Approved test pack for CLI and Gateway integration verification",
        "domains": ["networking"],
        "categories": ["networking.http_api"],
        "requirements": [
            {
                "id": "pack.cli.health_header",
                "version": "1.0.0",
                "level": "L2",
                "title": "CLI Pack Health Header",
                "description": "Verifies specialized pack header requirement",
                "mandatory": False,
                "domains": ["networking"],
                "categories": ["networking.http_api"],
                "capabilities": [],
                "check_kind": "pack.custom.health_header",
                "acceptance_criteria": "Health header present.",
                "adapter_type": "ulvo_http_api",
                "conflicts_with": [],
            }
        ],
        "profiles": [
            {
                "id": "networking.http_api.cli_hardened",
                "version": "1.0.0",
                "domain": "networking",
                "category": "networking.http_api",
                "title": "CLI Hardened HTTP API Profile",
                "description": "Profile supplied by specialized pack",
                "mandatory_requirement_ids": [
                    "universal.ulvo_runtime_resolvable",
                    "pack.cli.health_header",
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
                "requirement_id": "pack.cli.health_header",
                "check_kind": "pack.custom.health_header",
                "observed": {"ok": True, "message": "Header present"},
                "expected_verdict": "passed",
            },
            {
                "case_id": "neg_1",
                "requirement_id": "pack.cli.health_header",
                "check_kind": "pack.custom.health_header",
                "observed": {"ok": False, "error": "Header missing"},
                "expected_verdict": "failed",
            },
        ],
    }


def _setup_project(tmp_path: Path):
    db_path = tmp_path / "utavo.db"
    proj_dir = tmp_path / "api_proj"
    proj_dir.mkdir()
    db = Database(db_path)
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="cli-pack-api", path=proj_dir)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["networking"],
        categories=["networking.http_api"],
        contract={"http_binding": {"base_url": "http://127.0.0.1:9999"}},
    )
    return db_path, db, gw, proj


def test_qualify_and_verify_cli_pack_option_binds_and_invalidates_stale_plan(tmp_path: Path):
    db_path, _, _, proj = _setup_project(tmp_path)
    pack_dict = _valid_pack_dict()
    pack_file = tmp_path / "approved_pack.json"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")

    runner = CliRunner()

    # 1. qualify plan without vs with --pack
    r_base = runner.invoke(app, ["--db-path", str(db_path), "qualify", "plan", str(proj.id), "--json"])
    assert r_base.exit_code == 0, r_base.output
    base_plan = json.loads(r_base.stdout)

    r_pack = runner.invoke(
        app, ["--db-path", str(db_path), "qualify", "plan", str(proj.id), "--pack", str(pack_file), "--json"]
    )
    assert r_pack.exit_code == 0, r_pack.output
    pack_plan = json.loads(r_pack.stdout)
    assert pack_plan["catalog_hash"] != base_plan["catalog_hash"]
    assert pack_plan["plan_id"] != base_plan["plan_id"]

    # 2. verify plan without vs with --pack
    rv_base = runner.invoke(app, ["--db-path", str(db_path), "verify", "plan", str(proj.id), "--json"])
    assert rv_base.exit_code == 0, rv_base.output
    vbase_plan = json.loads(rv_base.stdout)

    rv_pack = runner.invoke(
        app, ["--db-path", str(db_path), "verify", "plan", str(proj.id), "--pack", str(pack_file), "--json"]
    )
    assert rv_pack.exit_code == 0, rv_pack.output
    vpack_plan = json.loads(rv_pack.stdout)
    assert vpack_plan["consolidated_plan_id"] != vbase_plan["consolidated_plan_id"]

    # 3. Modifying pack invalidates old plan IDs on both qualify run and verify run (fail closed)
    pack_dict["description"] = "Mutated pack after plan approval"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")

    rq_stale = runner.invoke(
        app,
        [
            "--db-path",
            str(db_path),
            "qualify",
            "run",
            str(proj.id),
            "--approve",
            "--plan-id",
            pack_plan["plan_id"],
            "--pack",
            str(pack_file),
            "--json",
        ],
    )
    assert rq_stale.exit_code == 1
    assert json.loads(rq_stale.stdout)["verdict"] == "blocked"

    rv_stale = runner.invoke(
        app,
        [
            "--db-path",
            str(db_path),
            "verify",
            "run",
            str(proj.id),
            "--approve",
            "--plan-id",
            vpack_plan["consolidated_plan_id"],
            "--pack",
            str(pack_file),
            "--json",
        ],
    )
    assert rv_stale.exit_code == 1
    assert json.loads(rv_stale.stdout)["overall_verdict"] == "blocked"


def test_agent_gateway_pack_paths_and_stale_rejection(tmp_path: Path):
    _, _, gw, proj = _setup_project(tmp_path)
    pack_dict = _valid_pack_dict()
    pack_file = tmp_path / "gw_pack.json"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")

    r_base = gw.resolve_verification_plan(str(proj.id))
    r_pack = gw.inspect_plan(str(proj.id), pack_paths=[str(pack_file)])
    assert r_base.ok and r_pack.ok, (r_base.message, r_pack.message)
    assert r_pack.plan_id != r_base.plan_id

    pack_dict["description"] = "Mutated gateway pack"
    pack_file.write_text(json.dumps(pack_dict, indent=2), encoding="utf-8")
    r_exec = gw.execute_approved_plan(
        str(proj.id),
        plan_id=r_pack.plan_id,
        approved=True,
        pack_paths=[str(pack_file)],
    )
    assert r_exec.ok is False
    assert r_exec.error_code.value == "plan_mismatch"


def test_ulvo_keep_env_flags_ephemeral_for_temp_and_persistent_for_workspace(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("UTAVO_ULVO_LIFECYCLE", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_KEEP_ENV", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_EPHEMERAL", raising=False)

    # Undeclared paths (even under TEMP) default conservatively to persistent under legacy non-session ULVO
    legacy_bin = "__legacy_non_session_ulvo__"
    tmp_proj = Path(tempfile.gettempdir()) / "utavo_ephemeral_probe_dir"
    assert ulvo_keep_env_flags(tmp_proj, ulvo_bin=legacy_bin) == ["--keep-env"]
    assert ulvo_keep_env_flags(tmp_path, ulvo_bin=legacy_bin) == ["--keep-env"]

    # Persistent workspace project defaults to --keep-env under legacy ULVO
    ws_proj = Path(__file__).resolve().parents[2]
    assert ulvo_keep_env_flags(ws_proj, ulvo_bin=legacy_bin) == ["--keep-env"]

    # Explicit overrides take precedence for non-active projects, while the active process's own
    # project remains protected against legacy non-isolated disposable teardown
    fake_prefix = tmp_path / "ulvo_active_venv"
    fake_prefix.mkdir()
    (fake_prefix / ".ulvo_ownership.json").write_text(
        json.dumps({"project_canonical_path": str(ws_proj.resolve())}),
        encoding="utf-8",
    )
    monkeypatch.setattr("utavo.execution.ulvo_runner.sys.prefix", str(fake_prefix))
    monkeypatch.setenv("UTAVO_ULVO_EPHEMERAL", "1")
    assert ulvo_keep_env_flags(tmp_proj, ulvo_bin=legacy_bin) == []
    assert ulvo_keep_env_flags(ws_proj, ulvo_bin=legacy_bin) == ["--keep-env"]
    monkeypatch.setenv("UTAVO_ULVO_KEEP_ENV", "1")
    assert ulvo_keep_env_flags(tmp_proj, ulvo_bin=legacy_bin) == ["--keep-env"]
