import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from utavo.cli.main import app
from utavo.execution.bindings import (
    extract_specialized_binding,
    normalize_and_validate_contract_binding,
)


def test_unified_binding_rejects_malformed_unknown_and_conflicting():
    with pytest.raises(ValueError, match="JSON object"):
        normalize_and_validate_contract_binding(["not", "an", "object"])

    with pytest.raises(ValueError, match="Unknown specialized binding"):
        normalize_and_validate_contract_binding({"quantum_binding": {"x": 1}})

    with pytest.raises(ValueError, match="Conflicting binding specification"):
        normalize_and_validate_contract_binding(
            {
                "binary_command": ["ulvo-a"],
                "orchestrator_binding": {"binary_command": ["ulvo-b"]},
            }
        )

    with pytest.raises(ValueError, match="non-empty list of non-empty strings"):
        normalize_and_validate_contract_binding(
            {"orchestrator_binding": {"binary_command": [""]}}
        )


def test_equivalent_file_and_inline_bindings_produce_identical_plan_id(tmp_path: Path):
    runner = CliRunner()
    payload = {
        "orchestrator_binding": {
            "binary_command": ["ulvo"],
            "version_args": ["--version"],
        }
    }
    bfile = tmp_path / "binding.json"
    bfile.write_text(json.dumps(payload), encoding="utf-8")

    proj = tmp_path / "orch_proj"
    proj.mkdir()

    def plan_for(mode: str) -> str:
        db = tmp_path / f"db_{mode}.db"
        r_add = runner.invoke(app, ["--db-path", str(db), "project", "add", str(proj), "--name", "Orch", "--json"])
        assert r_add.exit_code == 0, r_add.output
        pid = json.loads(r_add.output)["id"]
        flag = ["--binding-file", str(bfile)] if mode == "file" else ["--binding-json", json.dumps(payload)]
        r_cls = runner.invoke(
            app,
            [
                "--db-path", str(db),
                "qualify", "classify", pid,
                "--domain", "systems",
                "--category", "systems.runtime_orchestrator",
                "--capability", "orchestrator.dynamic_sessions",
                *flag,
                "--json",
            ],
        )
        assert r_cls.exit_code == 0, r_cls.output
        cls_j = json.loads(r_cls.output)
        assert cls_j["contract"]["binding_schema_version"] == "1.0"
        assert extract_specialized_binding(cls_j["contract"], "orchestrator_binding") == payload["orchestrator_binding"]
        r_pl = runner.invoke(app, ["--db-path", str(db), "qualify", "plan", pid, "--json"])
        assert r_pl.exit_code == 0, r_pl.output
        return json.loads(r_pl.output)["plan_id"]

    assert plan_for("file") == plan_for("inline")


def test_cli_rejects_both_binding_file_and_binding_json(tmp_path: Path):
    runner = CliRunner()
    db = tmp_path / "db_both.db"
    proj = tmp_path / "p"
    proj.mkdir()
    r_add = runner.invoke(app, ["--db-path", str(db), "project", "add", str(proj), "--name", "P", "--json"])
    pid = json.loads(r_add.output)["id"]
    bfile = tmp_path / "b.json"
    bfile.write_text("{}", encoding="utf-8")
    r_cls = runner.invoke(
        app,
        [
            "--db-path", str(db),
            "qualify", "classify", pid,
            "--domain", "systems",
            "--category", "systems.runtime_orchestrator",
            "--binding-file", str(bfile),
            "--binding-json", "{}",
        ],
    )
    assert r_cls.exit_code != 0
