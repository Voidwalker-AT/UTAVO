import json
from pathlib import Path
from typer.testing import CliRunner

from utavo.cli.main import app


def test_public_cli_classify_binding_json_populates_orchestrator_binding_and_nonempty_plan(tmp_path: Path):
    runner = CliRunner()
    db_path = tmp_path / "utavo.db"
    proj_dir = tmp_path / "sample_orch"
    proj_dir.mkdir()

    r_add = runner.invoke(app, ["--db-path", str(db_path), "project", "add", str(proj_dir), "--name", "Orch", "--json"])
    assert r_add.exit_code == 0, r_add.output
    pid = json.loads(r_add.output)["id"]

    binding = json.dumps({
        "orchestrator_binding": {
            "binary_command": ["ulvo"],
            "version_args": ["--version"],
        }
    })
    r_cls = runner.invoke(
        app,
        [
            "--db-path", str(db_path),
            "qualify", "classify", pid,
            "--domain", "systems",
            "--category", "systems.runtime_orchestrator",
            "--capability", "orchestrator.dynamic_sessions",
            "--binding-json", binding,
            "--json",
        ],
    )
    assert r_cls.exit_code == 0, r_cls.output
    cls_data = json.loads(r_cls.output)
    assert cls_data["contract"]["orchestrator_binding"]["binary_command"] == ["ulvo"]

    r_plan = runner.invoke(app, ["--db-path", str(db_path), "qualify", "plan", pid, "--json"])
    assert r_plan.exit_code == 0, r_plan.output
    plan_data = json.loads(r_plan.output)
    assert "systems.runtime_orchestrator" in plan_data["resolved_profile_ids"]
    assert len(plan_data["applicable_requirements"]) == 9
    assert plan_data["plan_id"]
