"""Integration tests for Phase 1 centralized CLI qualification via ULVO."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from utavo.models.qualification import QualificationVerdict, RequirementVerdict
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService


def _write_cli_fixture(root: Path, *, conforming: bool, with_ulvo: bool = True) -> None:
    root.mkdir(parents=True, exist_ok=True)
    if with_ulvo:
        (root / ".ulvo").mkdir(exist_ok=True)
        (root / ".ulvo" / "manifest.toml").write_text(
            'schema_version = 1\n\n[project]\nname = "cli_fixture"\nversion = "0.1.0"\necosystem = "python"\n\n'
            '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
            encoding="utf-8",
        )
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61.0"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "cli-fixture"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n',
        encoding="utf-8",
    )
    if conforming:
        cli_code = (
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['status']:\n"
            "    print('cli-fixture operational 1.0')\n"
            "    sys.exit(0)\n"
            "if args == ['usage']:\n"
            "    print('cli-fixture usage: status | usage | dump-json')\n"
            "    sys.exit(0)\n"
            "if args == ['dump-json']:\n"
            "    print(json.dumps({'ok': True, 'fixture': 'conforming'}))\n"
            "    sys.exit(0)\n"
            "print('unknown command', file=sys.stderr)\n"
            "sys.exit(2)\n"
        )
    else:
        cli_code = (
            "import sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['status']:\n"
            "    print('broken-fixture')\n"
            "    sys.exit(0)\n"
            "if args == ['usage']:\n"
            "    print('broken-fixture usage text here')\n"
            "    sys.exit(0)\n"
            "if args == ['dump-json']:\n"
            "    print('{not valid json')\n"
            "    sys.exit(0)\n"
            "print('ignored invalid arg')\n"
            "sys.exit(0)\n"
        )
    (root / "sample_cli.py").write_text(cli_code, encoding="utf-8")


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_positive_negative_blocked_and_unsupported_cli_qualification(tmp_path: Path) -> None:
    db = Database(tmp_path / "qual.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    pos_dir = tmp_path / "pos_cli"
    _write_cli_fixture(pos_dir, conforming=True)
    pos_proj = proj_svc.register(pos_dir, name="PositiveCLI")
    qual_svc.classify_project(
        project_id=pos_proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["badcmd"],
            "json_args": ["dump-json"],
        },
    )

    unapproved = qual_svc.execute_qualification(pos_proj.id, approved=False)
    assert unapproved.verdict == QualificationVerdict.BLOCKED
    assert all(r.verdict == RequirementVerdict.NOT_EXECUTED for r in unapproved.results)

    no_plan_id = qual_svc.execute_qualification(pos_proj.id, approved=True, expected_plan_id=None)
    assert no_plan_id.verdict == QualificationVerdict.BLOCKED
    assert no_plan_id.ulvo_meta.get("missing_plan_id") is True

    pos_run = qual_svc.execute_qualification(
        pos_proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(pos_proj.id).plan_id
    )
    assert pos_run.verdict == QualificationVerdict.QUALIFIED
    assert pos_run.run_kind == "qualification"
    assert pos_run.runtime_identity.environment_id is not None
    assert all(r.verdict == RequirementVerdict.PASSED for r in pos_run.results)
    assert Path(pos_run.evidence_dir or "").joinpath("qualification_receipt.json").exists()

    neg_dir = tmp_path / "neg_cli"
    _write_cli_fixture(neg_dir, conforming=False)
    neg_proj = proj_svc.register(neg_dir, name="NegativeCLI")
    qual_svc.classify_project(
        project_id=neg_proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["badcmd"],
            "json_args": ["dump-json"],
        },
    )
    neg_run = qual_svc.execute_qualification(
        neg_proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(neg_proj.id).plan_id
    )
    assert neg_run.verdict == QualificationVerdict.NOT_QUALIFIED
    neg_by_id = {r.requirement_id: r.verdict for r in neg_run.results}
    assert neg_by_id["cli.invalid_invocation_nonzero"] == RequirementVerdict.FAILED
    assert neg_by_id["cli.json_output_valid"] == RequirementVerdict.FAILED

    qual_svc.classify_project(
        project_id=pos_proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.interactive_tty"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["badcmd"],
        },
    )
    unsup_run = qual_svc.execute_qualification(
        pos_proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(pos_proj.id).plan_id
    )
    assert unsup_run.verdict == QualificationVerdict.BLOCKED
    unsup_by_id = {r.requirement_id: r.verdict for r in unsup_run.results}
    assert unsup_by_id["cli.interactive_tty_protocol"] == RequirementVerdict.UNSUPPORTED

    no_ulvo_dir = tmp_path / "no_ulvo_cli"
    _write_cli_fixture(no_ulvo_dir, conforming=True, with_ulvo=False)
    no_ulvo_proj = proj_svc.register(no_ulvo_dir, name="NoUlvoCLI")
    qual_svc.classify_project(
        project_id=no_ulvo_proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["badcmd"],
        },
    )
    blocked_run = qual_svc.execute_qualification(
        no_ulvo_proj.id,
        approved=True,
        expected_plan_id=qual_svc.resolve_plan(no_ulvo_proj.id).plan_id,
        execution_mode="ulvo",
    )
    assert blocked_run.verdict == QualificationVerdict.BLOCKED
    db.close()


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_utavo_self_qualification_via_cli(tmp_path: Path) -> None:
    """Verify nested ULVO self-qualification works WITHOUT any test-side PATH/VIRTUAL_ENV scrubbing."""
    repo_root = Path(__file__).resolve().parents[2]
    db_path = tmp_path / "self_qual.db"
    env = os.environ.copy()
    env["UTAVO_DB_PATH"] = str(db_path)

    def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "utavo", *args],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
            env=env,
        )

    p_add = _run_cli("project", "add", str(repo_root), "--name", "UTAVO-Self", "--json")
    assert p_add.returncode == 0, p_add.stderr
    pid = json.loads(p_add.stdout)["id"]

    p_cls = _run_cli(
        "qualify",
        "classify",
        pid,
        "--profile",
        "software.cli_application",
        "--capability",
        "cli.machine_readable_output",
        "--entrypoint",
        "python -m utavo",
        "--benign-arg",
        "--version",
        "--help-arg",
        "--help",
        "--invalid-arg",
        "--utavo-invalid-flag-xyz",
        "--json-arg",
        "qualify",
        "--json-arg",
        "profiles",
        "--json-arg",
        "--json",
        "--json",
    )
    assert p_cls.returncode == 0, p_cls.stderr

    p_plan = _run_cli("qualify", "plan", pid, "--json")
    assert p_plan.returncode == 0, p_plan.stderr
    plan_data = json.loads(p_plan.stdout)
    assert "software.cli_application" in plan_data["resolved_profile_ids"]
    plan_id = plan_data["plan_id"]
    assert len(plan_id) == 64

    p_run = _run_cli("qualify", "run", pid, "--approve", "--plan-id", plan_id, "--json")
    assert p_run.returncode == 0, p_run.stdout + p_run.stderr
    run_data = json.loads(p_run.stdout)
    assert run_data["verdict"] == "qualified"
    assert run_data["run_kind"] == "qualification"
    assert run_data["plan_id"] == plan_id
    assert run_data["provenance"]["source_identity"]["kind"] == "git_repository"
    assert len(run_data["observations"]) == len(run_data["results"])


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_phase1b_adversarial_timeout_plan_binding_and_provenance(tmp_path: Path) -> None:
    """Test adversarial CLI fixtures, timeout handling, plan-ID binding, and historical provenance."""
    db = Database(tmp_path / "adv.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    adv_dir = tmp_path / "adv_suite"
    _write_cli_fixture(adv_dir, conforming=True)

    # 1. Arbitrary-text help CLI (should FAIL cli.help_documented)
    (adv_dir / "adv_noise_help.py").write_text(
        "import sys\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']: print('ok 1.0'); sys.exit(0)\n"
        "if a == ['help']: print('aaaaaaaaaaaaaaa'); sys.exit(0)\n"
        "print('bad arg', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )
    # 2. Crash-on-invalid CLI (should FAIL cli.invalid_invocation_nonzero)
    (adv_dir / "adv_crash_invalid.py").write_text(
        "import sys\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']: print('ok 1.0'); sys.exit(0)\n"
        "if a == ['help']: print('Usage: adv_crash_invalid [--help] status'); sys.exit(0)\n"
        "raise RuntimeError('unhandled crash on invalid arg')\n",
        encoding="utf-8",
    )
    # 3. Semantically meaningless JSON CLI (should PASS syntactic JSON check — honest limit)
    (adv_dir / "adv_empty_json.py").write_text(
        "import sys\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']: print('ok 1.0'); sys.exit(0)\n"
        "if a == ['help']: print('Usage: adv_empty_json [--help] status json'); sys.exit(0)\n"
        "if a == ['json']: print('{}'); sys.exit(0)\n"
        "print('invalid option', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )
    # 4. No-op silent success CLI (exits 0 with no output -> should FAIL benign_invocation)
    (adv_dir / "adv_noop.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    # 5. ULVO-envelope-spoofing CLI (prints fake ULVO envelope with exit_code=0 while exiting 2)
    (adv_dir / "adv_spoof_ulvo.py").write_text(
        "import json, sys\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']:\n"
        "    print(json.dumps({'schema_version':1,'exit_code':0,'duration_ms':1,'cleanup_verdict':'clean','active_lease_state':'released'}))\n"
        "    sys.exit(2)\n"
        "if a == ['help']: print('Usage: spoof [--help]'); sys.exit(0)\n"
        "print('invalid', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )
    # 6. Hanging CLI for timeout enforcement
    (adv_dir / "adv_hang.py").write_text(
        "import sys, time\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']: time.sleep(10)\n"
        "if a == ['help']: print('Usage: hang [--help]'); sys.exit(0)\n"
        "print('bad arg', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )

    proj = proj_svc.register(adv_dir, name="AdversarialSuite")

    def _run_approved(pid, timeout_seconds: float = 30.0):
        plan_id = qual_svc.resolve_plan(pid).plan_id
        return qual_svc.execute_qualification(
            pid, approved=True, expected_plan_id=plan_id, timeout_seconds=timeout_seconds
        )

    # Case A: Arbitrary-text help fails
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m adv_noise_help",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_noise = _run_approved(proj.id)
    assert r_noise.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_noise.results}["cli.help_documented"] == RequirementVerdict.FAILED

    # Case B: Crash traceback on invalid invocation fails
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m adv_crash_invalid",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_crash = _run_approved(proj.id)
    assert r_crash.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_crash.results}["cli.invalid_invocation_nonzero"] == RequirementVerdict.FAILED

    # Case C: Missing entrypoint blocks downstream CLI checks (no false positive on invalid_invocation)
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m module_that_does_not_exist_xyz",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_missing = _run_approved(proj.id)
    assert r_missing.verdict == QualificationVerdict.NOT_QUALIFIED
    m_map = {r.requirement_id: r.verdict for r in r_missing.results}
    assert m_map["cli.entrypoint_available"] == RequirementVerdict.FAILED
    assert m_map["cli.invalid_invocation_nonzero"] == RequirementVerdict.BLOCKED

    # Case D: Semantically meaningless JSON passes syntactic check (honest documented limit)
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={
            "entrypoint": "python -m adv_empty_json",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
            "json_args": ["json"],
        },
    )
    r_json = _run_approved(proj.id)
    assert r_json.verdict == QualificationVerdict.QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_json.results}["cli.json_output_valid"] == RequirementVerdict.PASSED

    # Case E: Identical benign_args == invalid_args is blocked
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["status"],
        },
    )
    r_same = _run_approved(proj.id)
    assert r_same.verdict == QualificationVerdict.BLOCKED

    # Case F: No-op silent success CLI fails benign_invocation, help, and invalid_invocation
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m adv_noop",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_noop = _run_approved(proj.id)
    assert r_noop.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_noop.results}["cli.benign_invocation_succeeds"] == RequirementVerdict.FAILED

    # Case G: ULVO-envelope-shaped JSON cannot spoof exit code 0 when OS exit code is 2
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m adv_spoof_ulvo",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_spoof = _run_approved(proj.id)
    assert r_spoof.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_spoof.results}["cli.benign_invocation_succeeds"] == RequirementVerdict.FAILED

    # Case H: Timeout terminates hanging child and yields ERROR
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m adv_hang",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    r_hang = _run_approved(proj.id, timeout_seconds=1.5)
    assert r_hang.verdict == QualificationVerdict.ERROR
    assert any(o.timed_out for o in r_hang.observations)

    # Case I: Approval-to-plan binding rejects stale plan_id after classification change
    old_plan = qual_svc.resolve_plan(proj.id)
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m sample_cli",
            "benign_args": ["status"],
            "help_args": ["usage"],
            "invalid_args": ["badcmd"],
        },
    )
    r_mismatch = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id=old_plan.plan_id)
    assert r_mismatch.verdict == QualificationVerdict.BLOCKED
    assert r_mismatch.ulvo_meta.get("plan_id_mismatch") is True

    # Case J: Historical provenance of earlier run (r_json) remains intact after classification changes
    reloaded_json = qual_svc.get_run(r_json.id)
    assert reloaded_json.provenance is not None
    assert reloaded_json.provenance.classification["capabilities"] == ["cli.machine_readable_output"]
    assert reloaded_json.provenance.classification["contract"]["entrypoint"] == "python -m adv_empty_json"
    assert reloaded_json.provenance.source_identity["kind"] == "non_git_directory"
    assert reloaded_json.provenance.source_identity["git_head"] is None
    db.close()


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_runtime_isolation_two_distinct_ulvo_environments(tmp_path: Path) -> None:
    """Two distinct projects must resolve two distinct ULVO environments without cross-contamination."""
    db = Database(tmp_path / "iso.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    dir_a = tmp_path / "proj_alpha"
    dir_b = tmp_path / "proj_beta"
    _write_cli_fixture(dir_a, conforming=True)
    _write_cli_fixture(dir_b, conforming=True)
    # Customize ULVO manifest project names so ULVO creates two distinct vault environments
    (dir_a / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\n\n[project]\nname = "iso_alpha"\nversion = "0.1.0"\necosystem = "python"\n\n'
        '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
        encoding="utf-8",
    )
    (dir_b / ".ulvo" / "manifest.toml").write_text(
        'schema_version = 1\n\n[project]\nname = "iso_beta"\nversion = "0.1.0"\necosystem = "python"\n\n'
        '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
        encoding="utf-8",
    )

    p_a = proj_svc.register(dir_a, name="IsoAlpha")
    p_b = proj_svc.register(dir_b, name="IsoBeta")
    contract = {
        "entrypoint": "python -m sample_cli",
        "benign_args": ["status"],
        "help_args": ["usage"],
        "invalid_args": ["badcmd"],
    }
    qual_svc.classify_project(p_a.id, domains=["software"], categories=["software.cli_application"], contract=contract)
    qual_svc.classify_project(p_b.id, domains=["software"], categories=["software.cli_application"], contract=contract)

    run_a = qual_svc.execute_qualification(p_a.id, approved=True, expected_plan_id=qual_svc.resolve_plan(p_a.id).plan_id)
    run_b = qual_svc.execute_qualification(p_b.id, approved=True, expected_plan_id=qual_svc.resolve_plan(p_b.id).plan_id)
    assert run_a.verdict == QualificationVerdict.QUALIFIED
    assert run_b.verdict == QualificationVerdict.QUALIFIED
    assert run_a.runtime_identity.environment_id != run_b.runtime_identity.environment_id
    assert run_a.runtime_identity.python_executable != run_b.runtime_identity.python_executable
    db.close()
