"""Packaging contract tests for UTAVO v1.4.1 complete Windows x64 installer."""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_v141_version_alignment_across_all_manifests() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    assert m is not None
    ver = m.group(1)

    init_py = (ROOT / "src/utavo/__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{ver}"' in init_py

    pkg = json.loads((ROOT / "apps/utavo-desktop/package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == ver

    cargo = (ROOT / "apps/utavo-desktop/src-tauri/Cargo.toml").read_text(encoding="utf-8")
    m2 = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    assert m2 is not None and m2.group(1) == ver

    tauri = json.loads((ROOT / "apps/utavo-desktop/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
    assert tauri["version"] == ver


def test_v141_inno_setup_and_bootstrap_contract() -> None:
    iss_path = ROOT / "installer/utavo_installer.iss"
    ps1_path = ROOT / "installer/bootstrap_utavo_backend.ps1"
    assert iss_path.exists()
    assert ps1_path.exists()

    iss = iss_path.read_text(encoding="utf-8")
    for token in [
        "AppId={{B7F4E2D1-6C5A-4B8E-9D3F-1A2B3C4D5E6F}}",
        "PrivilegesRequired=lowest",
        "ArchitecturesAllowed=x64compatible",
        "OutputBaseFilename=UTAVO-v{#AppVersion}-windows-x64-setup",
        "bootstrap_utavo_backend.ps1",
        "utavo-{#AppVersion}-py3-none-any.whl",
        "wheel.sha256",
        "GetCustomSetupExitCode",
        "AddDirToUserPath",
        "RemoveDirFromUserPath",
        "IsWebView2Installed",
    ]:
        assert token in iss, f"Missing required directive in utavo_installer.iss: {token}"

    ps1 = ps1_path.read_text(encoding="utf-8")
    for token in [
        ".venv_staging",
        ".venv_backup",
        "[dogfood]",
        "visual_observation_available",
        "67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb",
        "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe",
        "install-backend-status.json",
    ]:
        assert token in ps1, f"Missing required logic in bootstrap_utavo_backend.ps1: {token}"
