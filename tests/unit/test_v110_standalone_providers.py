"""UTAVO v1.1.0 Standalone Execution Provider & Adversarial Control Suite (Phase 14)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from utavo.cli.main import app as cli_app
from utavo.execution.providers import (
    DISPOSABLE_ENV_MARKER,
    NATIVE_RECEIPT_SCHEMA_VERSION,
    EnvironmentReadiness,
    ExecutionMode,
    NativeExecutionProvider,
    ProviderUnavailableError,
    detect_ulvo_provider,
    discover_project_environments,
    discover_runtimes,
    resolve_execution_mode,
    safe_cleanup_disposable_env,
    save_global_provider_setting,
    select_execution_provider,
)
from utavo.execution.ulvo_pytest_adapter import UlvoPytestAdapter, parse_junit_xml_with_status
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.models.qualification import QualificationVerdict
from utavo.models.testing import RunStatus
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService
from utavo.services.testing_service import TestingService


def _hide_ulvo(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure ULVO is completely invisible for standalone tests."""
    monkeypatch.delenv("UTAVO_CANDIDATE_ULVO", raising=False)
    monkeypatch.delenv("UTAVO_REAL_ULVO", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_BIN", raising=False)
    monkeypatch.delenv("UTAVO_ULVO_PATH", raising=False)
    monkeypatch.delenv("ULVO_BIN", raising=False)
    monkeypatch.delenv("ULVO_EXE", raising=False)
    monkeypatch.delenv("UTAVO_EXECUTION_PROVIDER", raising=False)
    monkeypatch.delenv("UTAVO_PROVIDER", raising=False)
    orig_which = __import__("shutil").which

    def _no_ulvo_which(name: str, *args, **kwargs):
        if name and "ulvo" in str(name).lower():
            return None
        return orig_which(name, *args, **kwargs)

    monkeypatch.setattr("shutil.which", _no_ulvo_which)


def _make_python_cli_project(root: Path, *, defective: bool = False) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text('[project]\nname = "demo_cli"\nversion = "0.1.0"\n', encoding="utf-8")
    body = (
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "if '--help' in args:\n"
        "    print('Usage: demo_cli [--help|--version|--json]')\n"
        "    sys.exit(0)\n"
        "if '--version' in args:\n"
        "    print('demo_cli 0.1.0')\n"
        "    sys.exit(1 if " + ("True" if defective else "False") + " else 0)\n"
        "if '--json' in args:\n"
        "    print(json.dumps({'ok': True, 'tool': 'demo_cli'}))\n"
        "    sys.exit(0)\n"
        "sys.stderr.write('unknown option\\n')\n"
        "sys.exit(2)\n"
    )
    (root / "demo_cli.py").write_text(body, encoding="utf-8")
    tests_dir = root / "tests"
    tests_dir.mkdir(exist_ok=True)
    if defective:
        (tests_dir / "test_demo.py").write_text(
            "def test_broken():\n    assert 1 == 2, 'intentional defect'\n",
            encoding="utf-8",
        )
    else:
        (tests_dir / "test_demo.py").write_text(
            "def test_math():\n    assert 2 + 2 == 4\n\n"
            "def test_string():\n    assert 'utavo'.upper() == 'UTAVO'\n",
            encoding="utf-8",
        )
    return root


# 1. Precedence & Provider Selection Controls
def test_provider_precedence_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    settings_dir = tmp_path / "settings"

    # Default -> auto
    monkeypatch.delenv("UTAVO_EXECUTION_PROVIDER", raising=False)
    monkeypatch.delenv("UTAVO_PROVIDER", raising=False)
    mode, src = resolve_execution_mode(project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.AUTO and src == "default"

    # Global settings
    save_global_provider_setting(ExecutionMode.NATIVE, settings_dir=settings_dir)
    mode, src = resolve_execution_mode(project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.NATIVE and src == "global_settings"

    # Env overrides global
    monkeypatch.setenv("UTAVO_EXECUTION_PROVIDER", "ulvo")
    mode, src = resolve_execution_mode(project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.ULVO and src == "environment"

    # Project config overrides env
    (proj / ".utavo").mkdir()
    (proj / ".utavo" / "config.json").write_text(json.dumps({"execution_provider": "native"}), encoding="utf-8")
    mode, src = resolve_execution_mode(project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.NATIVE and src == "project_config"

    # Plan overrides project config
    mode, src = resolve_execution_mode(plan_mode="auto", project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.AUTO and src == "plan"

    # Invocation overrides all
    mode, src = resolve_execution_mode(invocation_mode="ulvo", plan_mode="auto", project_root=proj, settings_dir=settings_dir)
    assert mode == ExecutionMode.ULVO and src == "invocation"


def test_explicit_ulvo_mode_fails_closed_when_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    with pytest.raises(ProviderUnavailableError) as exc_info:
        select_execution_provider(mode="ulvo", project_root=tmp_path)
    assert exc_info.value.provider == "ulvo"


def test_auto_mode_selects_native_when_ulvo_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    provider, selection = select_execution_provider(mode="auto", project_root=tmp_path)
    assert isinstance(provider, NativeExecutionProvider)
    assert selection.selected_provider == "native"
    assert selection.ulvo_available is False
    assert "optional" in selection.selection_reason.lower()


def test_explicit_native_mode_never_probes_ulvo(tmp_path: Path) -> None:
    with patch("utavo.execution.providers.detect_ulvo_provider") as mock_probe:
        provider, selection = select_execution_provider(mode="native", project_root=tmp_path)
        assert isinstance(provider, NativeExecutionProvider)
        assert selection.selected_provider == "native"
        mock_probe.assert_not_called()


def test_provider_approval_fingerprint_changes_across_providers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    _, sel_native = select_execution_provider(mode="native", project_root=tmp_path)
    sel_ulvo_sim = sel_native.model_copy(update={"selected_provider": "ulvo", "environment_ownership": "ulvo_managed"})
    assert sel_native.approval_fingerprint() != sel_ulvo_sim.approval_fingerprint()


# 2. Read-only Runtime & Environment Discovery Controls
def test_read_only_runtime_and_multi_ecosystem_env_discovery(tmp_path: Path) -> None:
    runtimes = discover_runtimes(include_versions=True)
    assert any(r.ecosystem == "python" and r.available for r in runtimes)

    proj = tmp_path / "polyglot"
    proj.mkdir()
    (proj / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    (proj / "package.json").write_text('{"name":"x"}', encoding="utf-8")
    (proj / "Cargo.toml").write_text('[package]\nname="x"\n', encoding="utf-8")
    (proj / "App.csproj").write_text("<Project></Project>", encoding="utf-8")
    (proj / "go.mod").write_text("module example.com/x\n", encoding="utf-8")
    # Fake existing .venv
    venv_py = proj / ".venv" / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    venv_py.parent.mkdir(parents=True)
    venv_py.write_text("stub", encoding="utf-8")

    envs = discover_project_environments(proj)
    ecosystems = {e.ecosystem for e in envs}
    assert {"python", "node", "rust", "dotnet", "go"}.issubset(ecosystems)
    py_venv = [e for e in envs if e.kind == "project_venv"]
    assert len(py_venv) == 1 and py_venv[0].ownership == "user_managed"
    assert py_venv[0].status == EnvironmentReadiness.DEPENDENCIES_INSTALLED


# 3. Safety, Containment, Timeout, Bounded Output & Disposable Env Protection Controls
def test_native_provider_blocks_shell_injection_and_path_traversal(tmp_path: Path) -> None:
    from utavo.execution.ulvo_cli_adapter import validate_entrypoint

    _, ep_err = validate_entrypoint("demo_cli; whoami")
    assert ep_err is not None and "Unsafe" in ep_err

    provider = NativeExecutionProvider()
    with pytest.raises((ValueError, PermissionError)):
        provider.execute(["python", "arg\x00injected"], cwd=tmp_path, project_root=tmp_path)
    outside = tmp_path.parent
    with pytest.raises((ValueError, PermissionError)):
        provider.execute([sys.executable, "-c", "print(1)"], cwd=outside, project_root=tmp_path)


def test_native_provider_timeout_and_receipt(tmp_path: Path) -> None:
    provider = NativeExecutionProvider()
    res = provider.execute(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        cwd=tmp_path,
        project_root=tmp_path,
        timeout_seconds=1.0,
        evidence_dir=tmp_path / "ev",
        explicit_authorization=True,
    )
    assert res.timed_out is True
    assert res.native_receipt is not None
    assert res.native_receipt.schema_version == NATIVE_RECEIPT_SCHEMA_VERSION
    assert res.native_receipt.process_cleanup_verdict == "TERMINATED_ON_TIMEOUT"


def test_native_provider_bounded_large_output(tmp_path: Path) -> None:
    provider = NativeExecutionProvider()
    res = provider.execute(
        [sys.executable, "-c", "print('A' * 1500000)"],
        cwd=tmp_path,
        project_root=tmp_path,
        timeout_seconds=10.0,
        explicit_authorization=True,
    )
    assert res.exit_code == 0
    assert res.stdout_truncated is True
    assert len(res.stdout.encode("utf-8")) <= 1_100_000


def test_user_owned_env_protection_and_disposable_env_cleanup(tmp_path: Path) -> None:
    # Protected user directories MUST never be deleted
    for protected in (".venv", "venv", "node_modules", "unmarked_dir"):
        d = tmp_path / protected
        d.mkdir()
        (d / "keep.txt").write_text("user data", encoding="utf-8")
        with pytest.raises(PermissionError):
            safe_cleanup_disposable_env(d)
        assert (d / "keep.txt").is_file()

    # Disposable env requires approval
    provider = NativeExecutionProvider()
    with pytest.raises(PermissionError):
        with provider.disposable_python_env(project_root=tmp_path, approved=False):
            pass

    # Valid UTAVO-owned disposable marker allows safe cleanup
    disp = tmp_path / "utavo_disposable_env_test"
    disp.mkdir()
    (disp / DISPOSABLE_ENV_MARKER).write_text(
        json.dumps({"owner": "utavo", "disposable": True}), encoding="utf-8"
    )
    assert safe_cleanup_disposable_env(disp) is True
    assert not disp.exists()


def test_malformed_junit_xml_detected(tmp_path: Path) -> None:
    bad_xml = tmp_path / "junit.xml"
    bad_xml.write_text("<testsuite><broken", encoding="utf-8")
    items, state = parse_junit_xml_with_status(bad_xml)
    assert items == [] and state == "malformed"


# 4. End-to-End L4 Pytest & L0-L3 Qualification WITHOUT ULVO
def test_standalone_pytest_positive_and_defective_without_ulvo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    db = Database(tmp_path / "utavo.db")
    ps = ProjectService(db)
    ts = TestingService(db, project_service=ps, evidence_root=tmp_path / "evidence")

    # Positive project
    pos_root = _make_python_cli_project(tmp_path / "pos_proj", defective=False)
    proj = ps.register(pos_root, name="pos_proj")
    defn = ts.create_definition(name="pytest-unit", adapter="pytest")
    suite = ts.register_suite(project_id=proj.id, definition_id=defn.id, name="unit", target_path="tests", approved=False)

    # Unapproved suite -> BLOCKED
    blocked_run = ts.execute_suite(suite.id, execution_mode="auto")
    assert blocked_run.status == RunStatus.BLOCKED

    # Approved suite -> PASSED via native provider without ULVO
    suite_ok = ts.register_suite(project_id=proj.id, definition_id=defn.id, name="unit-ok", target_path="tests", approved=True)
    run = ts.execute_suite(suite_ok.id, execution_mode="auto", python_executable=sys.executable)
    assert run.status == RunStatus.PASSED
    assert run.passed == 2 and run.failed == 0 and run.total == 2
    assert run.runtime_identity.provider == "native"
    assert run.runtime_identity.ulvo_version is None
    assert run.ulvo_meta is not None and run.ulvo_meta.get("provider") == "native"
    assert run.ulvo_meta["native_receipt"]["schema_version"] == NATIVE_RECEIPT_SCHEMA_VERSION

    # Defective project -> FAILED honestly
    def_root = _make_python_cli_project(tmp_path / "def_proj", defective=True)
    dproj = ps.register(def_root, name="def_proj")
    dsuite = ts.register_suite(project_id=dproj.id, definition_id=defn.id, name="unit", target_path="tests", approved=True)
    drun = ts.execute_suite(dsuite.id, execution_mode="native", python_executable=sys.executable)
    assert drun.status == RunStatus.FAILED
    assert drun.failed == 1 and drun.passed == 0


def test_standalone_cli_qualification_positive_defective_and_stale_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    db = Database(tmp_path / "utavo.db")
    ps = ProjectService(db)
    qs = QualificationService(db, project_service=ps, evidence_root=tmp_path / "evidence")

    pos_root = _make_python_cli_project(tmp_path / "cli_pos", defective=False)
    proj = ps.register(pos_root, name="cli_pos")
    qs.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={
            "entrypoint": "python -m demo_cli",
            "benign_args": ["--version"],
            "help_args": ["--help"],
            "invalid_args": ["--definitely-invalid-flag"],
            "json_args": ["--json"],
        },
    )
    plan = qs.resolve_plan(proj.id)

    # Stale plan_id -> blocked
    stale = qs.execute_qualification(
        proj.id, approved=True, expected_plan_id="stale-id", execution_mode="auto", python_executable=sys.executable
    )
    assert stale.verdict == QualificationVerdict.BLOCKED

    # Valid approval -> QUALIFIED without ULVO
    qrun = qs.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan.plan_id, execution_mode="auto", python_executable=sys.executable
    )
    assert qrun.verdict == QualificationVerdict.QUALIFIED
    assert qrun.runtime_identity.provider == "native"
    assert qrun.runtime_identity.ulvo_version is None

    # Defective CLI -> FAILED honestly
    def_root = _make_python_cli_project(tmp_path / "cli_def", defective=True)
    dproj = ps.register(def_root, name="cli_def")
    qs.classify_project(
        dproj.id,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={
            "entrypoint": "python -m demo_cli",
            "benign_args": ["--version"],
            "help_args": ["--help"],
            "invalid_args": ["--definitely-invalid-flag"],
            "json_args": ["--json"],
        },
    )
    dplan = qs.resolve_plan(dproj.id)
    dqrun = qs.execute_qualification(
        dproj.id, approved=True, expected_plan_id=dplan.plan_id, execution_mode="native", python_executable=sys.executable
    )
    assert dqrun.verdict == QualificationVerdict.NOT_QUALIFIED
    assert not dqrun.is_qualified


# 5. CLI Doctor, Provider Subcommands, AgentGateway & MCP Standalone Controls
def test_cli_doctor_and_provider_commands_without_ulvo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    runner = CliRunner()
    db_file = tmp_path / "cli.db"

    # doctor in default auto mode -> exit 0, healthy without ULVO
    res = runner.invoke(cli_app, ["--db-path", str(db_file), "doctor", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert data["active_provider"] == "native"
    assert data["ulvo_available"] is False
    assert data["ulvo_optional"] is True

    # doctor in explicit ulvo mode -> fail-closed exit 1
    res_ulvo = runner.invoke(cli_app, ["--db-path", str(db_file), "doctor", "--provider", "ulvo", "--json"])
    assert res_ulvo.exit_code == 1
    data_ulvo = json.loads(res_ulvo.output)
    assert data_ulvo["ok"] is False

    # provider status & runtimes & envs
    res_st = runner.invoke(cli_app, ["--db-path", str(db_file), "provider", "status", "--json"])
    assert res_st.exit_code == 0
    assert json.loads(res_st.output)["selection"]["selected_provider"] == "native"

    res_rt = runner.invoke(cli_app, ["--db-path", str(db_file), "provider", "runtimes", "--json"])
    assert res_rt.exit_code == 0
    assert any(item["tool"] == "python" and item["available"] for item in json.loads(res_rt.output))


def test_gateway_and_mcp_standalone_without_ulvo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_ulvo(monkeypatch)
    db = Database(tmp_path / "gw.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    caps = gw.discover_capabilities()
    assert caps.ok is True
    assert caps.result["standalone_capable"] is True
    assert caps.result["ulvo_required"] is False
    assert caps.result["execution_providers"]["native"]["available"] is True

    proj_root = _make_python_cli_project(tmp_path / "mcp_proj")
    reg = gw.register_project(str(proj_root), name="mcp_proj")
    pid = reg.result["id"]

    mcp = UtavoMcpServer(gw, allow_execution=False)
    tools = {t["name"] for t in mcp.list_tools()}
    assert "inspect_providers" in tools and "discover_environments" in tools

    resp_prov = mcp.handle_message(json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "inspect_providers", "arguments": {"project_id": pid}}
    }))
    assert resp_prov is not None and resp_prov["result"]["isError"] is False
    assert resp_prov["result"]["structuredContent"]["result"]["selection"]["selected_provider"] == "native"

    resp_env = mcp.handle_message(json.dumps({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "discover_environments", "arguments": {"project_id": pid}}
    }))
    assert resp_env is not None and resp_env["result"]["isError"] is False
    assert len(resp_env["result"]["structuredContent"]["result"]["environments"]) >= 1


def test_ulvo_provider_surfaces_json_error_and_cleans_temp_evidence(tmp_path: Path) -> None:
    """Regression test: UlvoExecutionProvider surfaces JSON error on exit!=0 and cleans internal temp evidence_dir."""
    from utavo.execution.providers import UlvoExecutionProvider, UlvoProbeResult

    fake_probe = UlvoProbeResult(available=True, compatible=True, executable="ulvo", version="ulvo 1.4.0")
    provider = UlvoExecutionProvider("ulvo", probe=fake_probe)
    captured_dirs: list[Path] = []

    def _fake_run_ulvo_command(**kwargs):
        captured_dirs.append(Path(kwargs["evidence_dir"]))
        return {
            "command_argv": ["ulvo", "run", "--json", str(tmp_path), "python", "-c", "print(1)"],
            "exit_code": 1,
            "stdout": json.dumps({"error": "ULVO project manifest not found", "schema_version": 1}),
            "stderr": "",
            "timed_out": False,
            "launch_error": None,
            "native_receipt": None,
            "ulvo_envelope": {"error": "ULVO project manifest not found", "schema_version": 1},
        }

    with patch("utavo.execution.providers.run_ulvo_command", side_effect=_fake_run_ulvo_command):
        res = provider.execute(["python", "-c", "print(1)"], cwd=tmp_path, project_root=tmp_path)

    assert res.exit_code == 1
    assert res.error_message == "ULVO project manifest not found"
    assert len(captured_dirs) == 1
    assert not captured_dirs[0].exists()


def test_separate_project_venv_standalone_execution_without_ulvo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Phase 4 CI acceptance: target project executes in its own separate .venv with target-only dep and zero ULVO."""
    import subprocess as _sp

    _hide_ulvo(monkeypatch)
    proj = tmp_path / "target_proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "pyproject.toml").write_text('[project]\nname = "target_proj"\nversion = "0.1.0"\n', encoding="utf-8")

    # Create a real separate venv for the target project (Environment B)
    target_venv = proj / ".venv"
    _sp.run([sys.executable, "-m", "venv", "--without-pip", str(target_venv)], check=True)
    venv_py = target_venv / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    assert venv_py.is_file()

    # Install a target-only package exclusively inside Environment B's site-packages (NOT in UTAVO's env)
    site_pkgs = next(target_venv.glob("Lib/site-packages" if os.name == "nt" else "lib/python*/site-packages"))
    (site_pkgs / "target_only_dep_v111.py").write_text("MAGIC_VALUE = 'ENV_B_ISOLATED_OK'\n", encoding="utf-8")

    # Verify target-only dep is NOT importable in current UTAVO interpreter
    with pytest.raises(ModuleNotFoundError):
        __import__("target_only_dep_v111")

    # Track all subprocess launches to prove neither ulvo.exe nor ulvo-agent.exe is invoked
    launched_executables: list[str] = []
    orig_popen = _sp.Popen

    def _tracked_popen(args, *a, **kw):
        cmd0 = str(args[0]) if isinstance(args, (list, tuple)) and args else str(args)
        launched_executables.append(cmd0)
        return orig_popen(args, *a, **kw)

    monkeypatch.setattr(_sp, "Popen", _tracked_popen)

    provider, selection = select_execution_provider(mode="auto", project_root=proj)
    assert isinstance(provider, NativeExecutionProvider)
    assert selection.selected_provider == "native"
    assert selection.environment_ownership == "user_managed"
    assert Path(selection.python_executable or "").resolve() == venv_py.resolve()

    res = provider.execute(
        [
            selection.python_executable or str(venv_py),
            "-c",
            "import sys, target_only_dep_v111; print(sys.prefix); print(target_only_dep_v111.MAGIC_VALUE)",
        ],
        cwd=proj,
        project_root=proj,
        timeout_seconds=20.0,
        evidence_dir=tmp_path / "ev",
        explicit_authorization=True,
    )
    assert res.exit_code == 0, res.stderr
    assert "ENV_B_ISOLATED_OK" in res.stdout
    assert str(target_venv.resolve()).lower() in res.stdout.lower()
    assert res.native_receipt is not None
    assert res.native_receipt.schema_version == NATIVE_RECEIPT_SCHEMA_VERSION
    assert all("ulvo" not in Path(exe).name.lower() for exe in launched_executables)

