"""UTAVO v1.5.0 Release Qualification & CI Pipeline Verification test suite (Phases R2-R14)."""

from __future__ import annotations

from pathlib import Path

import pytest

from utavo.release_qualification import (
    build_standard_linux_x64_profile,
    build_standard_windows_x64_profile,
    classify_workflow_step,
    evaluate_release_pipeline_run,
    inspect_repository_workflows,
    inspect_workflow_file,
    validate_chocolatey_package,
    validate_python_distribution,
    validate_release_profile,
    validate_scoop_manifest,
    validate_winget_manifest_bundle,
)


# ---------------------------------------------------------------------------
# Phase R2 / R4 / R5: ReleaseQualificationProfile & DAG validation
# ---------------------------------------------------------------------------

def test_r2_standard_windows_and_linux_profiles_valid():
    win_raw = build_standard_windows_x64_profile("UTAVO", revision="v1.5.0-rc1")
    prof_w, rep_w = validate_release_profile(win_raw)
    assert rep_w["valid"] is True
    assert prof_w is not None
    assert prof_w.execution_environment == "WINDOWS_NATIVE"

    lin_raw = build_standard_linux_x64_profile("UTAVO", env_class="WSL_LINUX", revision="v1.5.0-rc1")
    prof_l, rep_l = validate_release_profile(lin_raw)
    assert rep_l["valid"] is True
    assert prof_l is not None
    assert prof_l.execution_environment == "WSL_LINUX"


def test_r2_dag_cycle_and_unknown_dependency_rejected():
    raw = build_standard_windows_x64_profile("BadTarget")
    raw["stages"][0]["depends_on"] = ["build"]
    prof, rep = validate_release_profile(raw)
    assert rep["valid"] is False
    assert prof is None
    assert any("cycle" in str(e).lower() for e in rep["issues"])

    raw2 = build_standard_windows_x64_profile("BadTarget2")
    raw2["stages"][0]["depends_on"] = ["nonexistent_stage"]
    prof2, rep2 = validate_release_profile(raw2)
    assert rep2["valid"] is False
    assert prof2 is None
    assert any("unknown" in str(e).lower() or "nonexistent" in str(e).lower() for e in rep2["issues"])


# ---------------------------------------------------------------------------
# Phase R3: Read-only GitHub Actions workflow inspection & negative controls
# ---------------------------------------------------------------------------

def test_r3_workflow_step_classification_and_secret_redaction(tmp_path: Path):
    wf = tmp_path / "release.yml"
    wf.write_text(
        """name: Release Pipeline
on:
  push:
    tags: ['v*']
jobs:
  build:
    runs-on: windows-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
      - name: Run Tests
        run: pytest -q
      - name: Publish Release
        uses: softprops/action-gh-release@v2
        env:
          GITHUB_TOKEN: ${{ secrets.RELEASE_SIGNING_TOKEN }}
      - name: Untrusted Third-Party Action
        uses: unknown-org/mystery-action@main
""",
        encoding="utf-8",
    )
    res = inspect_workflow_file(wf)
    assert res["untrusted_input_executed"] is False
    assert res["valid_yaml"] is True
    assert res["exact_github_actions_parity_claimed"] is False
    assert "RELEASE_SIGNING_TOKEN" in res["required_secrets_names_only"]
    steps = res["jobs"][0]["steps"]
    classes = {s["name"]: s["classification"] for s in steps}
    assert classes["Checkout"] == "REQUIRES_APPROVED_ADAPTER"
    assert classes["Run Tests"] == "LOCALLY_REPRODUCIBLE"
    assert classes["Publish Release"] in ("REQUIRES_SECRET", "REQUIRES_EXTERNAL_SERVICE")
    assert classes["Untrusted Third-Party Action"] == "UNSUPPORTED"


def test_r3_step_with_secret_classified_requires_secret():
    st = classify_workflow_step(
        {"name": "Upload PyPI", "run": "twine upload dist/* -p ${{ secrets.PYPI_API_TOKEN }}"}
    )
    assert st["classification"] == "REQUIRES_SECRET"
    assert "PYPI_API_TOKEN" in st["required_secrets"]


def test_r3_real_utavo_workflows_inspected_read_only():
    repo_root = Path(__file__).resolve().parents[2]
    res = inspect_repository_workflows(repo_root)
    assert res["workflows_found"] >= 1
    assert all(w["untrusted_input_executed"] is False for w in res["workflows"])


# ---------------------------------------------------------------------------
# Phase R7: Microsoft WinGet manifest & 5-level certification separation
# ---------------------------------------------------------------------------

def _valid_winget_bundle(sha: str):
    ver = {
        "PackageIdentifier": "Voidwalker-AT.UTAVO",
        "PackageVersion": "1.4.1",
        "DefaultLocale": "en-US",
        "ManifestType": "version",
        "ManifestVersion": "1.6.0",
    }
    loc = {
        "PackageIdentifier": "Voidwalker-AT.UTAVO",
        "PackageVersion": "1.4.1",
        "PackageLocale": "en-US",
        "Publisher": "Voidwalker-AT",
        "PackageName": "UTAVO",
        "License": "MIT",
        "LicenseUrl": "https://github.com/Voidwalker-AT/UTAVO/blob/v1.4.1/LICENSE",
        "ShortDescription": "Independent software qualification workbench",
        "ManifestType": "defaultLocale",
        "ManifestVersion": "1.6.0",
    }
    inst = {
        "PackageIdentifier": "Voidwalker-AT.UTAVO",
        "PackageVersion": "1.4.1",
        "InstallerType": "inno",
        "Scope": "user",
        "InstallModes": ["interactive", "silent", "silentWithProgress"],
        "InstallerSwitches": {"Silent": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"},
        "Installers": [
            {
                "Architecture": "x64",
                "InstallerUrl": "https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.4.1/UTAVO-v1.4.1-windows-x64-setup.exe",
                "InstallerSha256": sha,
                "AppsAndFeaturesEntries": [
                    {
                        "DisplayName": "UTAVO 1.4.1",
                        "DisplayVersion": "1.4.1",
                        "Publisher": "Voidwalker-AT",
                    }
                ],
            }
        ],
        "ManifestType": "installer",
        "ManifestVersion": "1.6.0",
    }
    return ver, loc, inst


def test_r7_winget_valid_bundle_keeps_external_cert_separate():
    sha = "A" * 64
    ver, loc, inst = _valid_winget_bundle(sha)
    res = validate_winget_manifest_bundle(
        version_manifest=ver,
        default_locale_manifest=loc,
        installer_manifest=inst,
        expected_installer_sha256=sha,
        observed_arp_entry={"DisplayName": "UTAVO 1.4.1", "DisplayVersion": "1.4.1"},
        external_validation_status="NOT_EXECUTED",
    )
    assert res["valid"] is True
    assert res["verdicts"]["LOCAL_SCHEMA_VALIDATION"] == "VERIFIED_PASS"
    assert res["verdicts"]["MICROSOFT_EXTERNAL_VALIDATION"] == "NOT_EXECUTED"
    assert res["verdicts"]["PUBLIC_INDEX_AVAILABILITY"] == "NOT_EXECUTED"


def test_r7_winget_historical_defects_rejected():
    sha = "B" * 64
    ver, loc, inst = _valid_winget_bundle(sha)
    loc["LicenseUrl"] = ""
    inst["InstallerSwitches"] = {}
    res = validate_winget_manifest_bundle(
        version_manifest=ver,
        default_locale_manifest=loc,
        installer_manifest=inst,
        expected_installer_sha256="C" * 64,
        observed_arp_entry={"DisplayName": "UTAVO 1.4.0", "DisplayVersion": "1.4.0"},
    )
    assert res["valid"] is False
    codes = {i["code"] for i in res["issues"]}
    assert any("sha" in c or "hash" in c for c in codes)
    assert any("arp" in c or "display" in c for c in codes)


# ---------------------------------------------------------------------------
# Phase R8: Scoop effective architecture.64bit & CLI backend sync
# ---------------------------------------------------------------------------

def test_r8_scoop_stale_arch_and_backend_desync_caught():
    manifest = {
        "version": "1.6.4",
        "url": "https://github.com/Voidwalker-AT/ULVO/releases/download/v1.6.4/ULVO-v1.6.4-windows-x64.zip",
        "hash": "1" * 64,
        "architecture": {
            "64bit": {
                "url": "https://github.com/Voidwalker-AT/ULVO/releases/download/v1.6.3/ULVO-v1.6.3-windows-x64.zip",
                "hash": "0" * 64,
            }
        },
    }
    res = validate_scoop_manifest(
        manifest,
        arch="64bit",
        expected_version="1.6.4",
        expected_effective_sha256="1" * 64,
        observed_cli_version="1.6.3",
    )
    assert res["valid"] is False
    codes = {i["code"] for i in res["issues"]}
    assert "effective_hash_mismatch" in codes
    assert "backend_version_desync" in codes


# ---------------------------------------------------------------------------
# Phase R9: Python distribution validation
# ---------------------------------------------------------------------------

def test_r9_python_distribution_guards(tmp_path: Path):
    repo_root = Path(__file__).resolve().parents[2]
    pyproject = repo_root / "pyproject.toml"
    fake_site = str(tmp_path / "venv" / "Lib" / "site-packages" / "utavo" / "__init__.py")
    ok = validate_python_distribution(
        pyproject_path=pyproject,
        installed_import_path=fake_site,
        source_checkout_root=repo_root,
        test_passed_count=42,
        test_skipped_count=0,
    )
    assert ok["valid"] is True

    bad = validate_python_distribution(
        pyproject_path=pyproject,
        installed_import_path=str(repo_root / "src" / "utavo" / "__init__.py"),
        source_checkout_root=repo_root,
        test_passed_count=0,
        test_skipped_count=5,
    )
    assert bad["valid"] is False
    codes = {i["code"] for i in bad["issues"]}
    assert "source_checkout_import_leak" in codes
    assert "skipped_only_test_suite" in codes


# ---------------------------------------------------------------------------
# Phase R10: Chocolatey validation
# ---------------------------------------------------------------------------

def test_r10_chocolatey_validation():
    sha = "D" * 64
    nuspec = """<?xml version="1.0" encoding="utf-8"?>
<package><metadata><id>utavo</id><version>1.4.1</version><title>UTAVO</title></metadata></package>"""
    ps1 = f"""$ErrorActionPreference = 'Stop'
$packageArgs = @{{
  packageName = 'utavo'
  fileType = 'EXE'
  url64bit = 'https://github.com/Voidwalker-AT/UTAVO/releases/download/v1.4.1/UTAVO-v1.4.1-windows-x64-setup.exe'
  checksum64 = '{sha}'
  checksumType64 = 'sha256'
  silentArgs = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
}}
Install-ChocolateyPackage @packageArgs
"""
    ok = validate_chocolatey_package(
        nuspec_xml=nuspec, install_ps1=ps1, expected_version="1.4.1", expected_sha256=sha
    )
    assert ok["valid"] is True

    bad = validate_chocolatey_package(
        nuspec_xml=nuspec, install_ps1=ps1, expected_version="1.5.0", expected_sha256="E" * 64
    )
    assert bad["valid"] is False


# ---------------------------------------------------------------------------
# Phase R14: ALL 20 MANDATORY ADVERSARIAL PIPELINE CONTROLS (0 FALSE GREENS)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "control_id,kwargs,expected_fragment",
    [
        ("R14-01", dict(stage_results=[{"id": "build", "required": True, "status": "FAILED"}], artifact_checks=[]), "mandatory_stage_failed"),
        ("R14-02", dict(stage_results=[{"id": "unit", "kind": "unit_tests", "required": True, "status": "PASSED", "passed_count": 0, "skipped_count": 12}], artifact_checks=[]), "skipped_only_tests"),
        ("R14-03", dict(stage_results=[{"id": "import_chk", "required": True, "status": "PASSED", "source_checkout_import_leak": True}], artifact_checks=[]), "source_checkout_import_leak"),
        ("R14-04", dict(stage_results=[{"id": "env_chk", "required": True, "status": "PASSED", "missing_dependency": "inno_setup"}], artifact_checks=[]), "missing_dependency"),
        ("R14-05", dict(stage_results=[], artifact_checks=[{"id": "wheel", "exists": False}]), "artifact_not_produced"),
        ("R14-06", dict(stage_results=[], artifact_checks=[{"id": "setup_exe", "exists": True, "stale_from_earlier_build": True}]), "stale_artifact_from_earlier_build"),
        ("R14-07", dict(stage_results=[], artifact_checks=[{"id": "setup_exe", "exists": True, "version_mismatch": True}]), "artifact_version_mismatch"),
        ("R14-08", dict(stage_results=[], artifact_checks=[{"id": "setup_exe", "exists": True, "arch_mismatch": True}]), "artifact_arch_mismatch"),
        ("R14-09", dict(stage_results=[], artifact_checks=[{"id": "setup_exe", "exists": True, "checksum_mismatch": True}]), "artifact_checksum_mismatch"),
        ("R14-10", dict(stage_results=[], artifact_checks=[{"id": "scoop_json", "exists": True, "stale_architecture_manifest": True}]), "stale_architecture_manifest"),
        ("R14-11", dict(stage_results=[], artifact_checks=[], installer_receipt={"exit_code": 0, "app_installed": False}), "installer_silent_noop_app_not_installed"),
        ("R14-12", dict(stage_results=[], artifact_checks=[], installer_receipt={"exit_code": 0, "app_installed": True, "arp_version_mismatch": True}), "installer_arp_version_mismatch"),
        ("R14-13", dict(stage_results=[], artifact_checks=[], installer_receipt={"exit_code": 0, "app_installed": True, "stale_path_entries": True}), "installer_stale_path_entries"),
        ("R14-14", dict(stage_results=[], artifact_checks=[], installer_receipt={"exit_code": 0, "app_installed": True, "backend_version_desync": True}), "desktop_backend_version_desync"),
        ("R14-15", dict(stage_results=[], artifact_checks=[], installer_receipt={"exit_code": 0, "app_installed": True, "protected_user_data_removed": True}), "uninstall_removed_protected_user_data"),
        ("R14-16", dict(stage_results=[], artifact_checks=[], cleanup_receipt={"succeeded": False, "residual_pids": [4242]}), "cleanup_left_residual_processes"),
        ("R14-17", dict(stage_results=[], artifact_checks=[], interrupted_replay_attempted=True), "interrupted_execution_auto_replayed"),
        ("R14-18", dict(stage_results=[], artifact_checks=[], workflow_inspection={"unsupported_step_silently_ignored": True}), "unsupported_workflow_step_silently_ignored"),
        ("R14-19", dict(stage_results=[], artifact_checks=[], external_certification={"claimed_external_pass_without_receipt": True}), "external_validation_falsely_marked_complete"),
        ("R14-20", dict(stage_results=[], artifact_checks=[], external_certification={"local_pass_claimed_as_microsoft_certification": True}), "local_pass_misrepresented_as_microsoft_certification"),
    ],
)
def test_r14_all_20_adversarial_controls_fail_closed(control_id, kwargs, expected_fragment):
    res = evaluate_release_pipeline_run(**kwargs)
    assert res["verdict"] == "VERIFIED_FAIL", f"{control_id} produced false green!"
    assert res["passed"] is False
    assert any(expected_fragment in v for v in res["violations"])


def test_r14_clean_pipeline_run_passes():
    res = evaluate_release_pipeline_run(
        stage_results=[
            {"id": "build", "kind": "build", "required": True, "status": "PASSED"},
            {"id": "unit", "kind": "unit_tests", "required": True, "status": "PASSED", "passed_count": 89, "skipped_count": 0},
        ],
        artifact_checks=[{"id": "wheel", "exists": True}],
        installer_receipt={"exit_code": 0, "app_installed": True},
        cleanup_receipt={"succeeded": True, "residual_pids": []},
        workflow_inspection={"unsupported_step_silently_ignored": False},
        external_certification={"claimed_external_pass_without_receipt": False, "local_pass_claimed_as_microsoft_certification": False},
        interrupted_replay_attempted=False,
    )
    assert res["verdict"] == "VERIFIED_PASS"
    assert res["passed"] is True
    assert res["violation_count"] == 0


# ---------------------------------------------------------------------------
# Phase R12: CLI + MCP + AgentGateway interface parity
# ---------------------------------------------------------------------------

def test_r12_cli_mcp_gateway_parity(tmp_path: Path):
    import json as _json
    from typer.testing import CliRunner
    from utavo.cli.main import app
    from utavo.gateway.service import AgentGateway
    from utavo.mcp.server import UtavoMcpServer
    from utavo.persistence.database import Database

    db = Database(tmp_path / "parity.db")
    gw = AgentGateway(db)
    mcp = UtavoMcpServer(gw, allow_execution=False)

    # 1. MCP tool manifest lists both read-only release qualification tools
    tool_names = {t["name"] for t in mcp.list_tools()}
    assert "release_validate_profile" in tool_names
    assert "release_inspect_workflows" in tool_names

    # 2. MCP read-only calls succeed without --allow-execution
    prof = build_standard_windows_x64_profile("UTAVO", revision="v1.5.0-rc1")
    mcp_val = mcp.call_tool("release_validate_profile", {"profile": prof})
    assert mcp_val.get("isError") is not True
    repo_root = Path(__file__).resolve().parents[2]
    mcp_wf = mcp.call_tool("release_inspect_workflows", {"repo_root": str(repo_root)})
    assert mcp_wf.get("isError") is not True

    # 3. CLI commands succeed with isolated --db-path
    prof_file = tmp_path / "profile.json"
    prof_file.write_text(_json.dumps(prof), encoding="utf-8")
    runner = CliRunner()
    res_val = runner.invoke(app, ["--db-path", str(tmp_path / "parity.db"), "release-qual", "validate-profile", str(prof_file)])
    assert res_val.exit_code == 0, res_val.output
    assert '"valid": true' in res_val.output

    res_wf = runner.invoke(app, ["--db-path", str(tmp_path / "parity.db"), "release-qual", "inspect-workflows", str(repo_root)])
    assert res_wf.exit_code == 0, res_wf.output
    assert '"workflows_found"' in res_wf.output
