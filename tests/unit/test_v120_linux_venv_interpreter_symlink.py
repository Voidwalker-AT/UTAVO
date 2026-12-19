"""Phase 3 regression tests: preserve venv interpreter invocation path without dereferencing symlinks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from utavo.execution.providers import (
    NativeExecutionProvider,
    ProviderUnavailableError,
    build_python_interpreter_identity,
)


def _create_standard_venv(venv_dir: Path) -> Path:
    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True, timeout=60)
    cand = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    assert cand.is_file()
    return cand


def test_venv_invocation_path_preserves_symlink_and_child_sys_prefix(tmp_path: Path) -> None:
    proj = tmp_path / "proj with spaces café"
    proj.mkdir(parents=True)
    venv_dir = proj / ".venv"
    venv_py = _create_standard_venv(venv_dir)

    # Install a synthetic target-only package exclusively inside this venv's site-packages
    sp_env = dict(os.environ)
    sp_env["PYTHONUTF8"] = "1"
    sp_out = subprocess.check_output(
        [str(venv_py), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        text=True,
        encoding="utf-8",
        env=sp_env,
    ).strip()
    target_mod = Path(sp_out) / "utavo_target_only_pkg_v120.py"
    target_mod.write_text("VALUE = 'from_target_venv_only'\n", encoding="utf-8")

    # Auto-discovered .venv must preserve invocation path (never dereference to base Python)
    prov = NativeExecutionProvider()
    ident = prov.resolve_python_interpreter_identity(proj)
    assert os.path.normcase(ident.invocation_path) == os.path.normcase(os.path.abspath(str(venv_py)))
    assert ident.venv_root is not None
    assert os.path.normcase(ident.venv_root) == os.path.normcase(os.path.abspath(str(venv_dir)))

    # Execute real child Python probe through NativeExecutionProvider
    probe_code = (
        "import json, sys, utavo_target_only_pkg_v120; "
        "print(json.dumps({"
        "'executable': sys.executable, "
        "'prefix': sys.prefix, "
        "'base_prefix': sys.base_prefix, "
        "'value': utavo_target_only_pkg_v120.VALUE"
        "}))"
    )
    res = prov.execute(
        ["python", "-c", probe_code],
        cwd=proj,
        project_root=proj,
        timeout_seconds=30.0,
        explicit_authorization=True,
    )
    assert res.exit_code == 0, f"stderr={res.stderr} stdout={res.stdout}"
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert data["value"] == "from_target_venv_only"
    assert os.path.normcase(os.path.abspath(data["prefix"])) == os.path.normcase(os.path.abspath(str(venv_dir)))
    assert res.runtime_identity.python_executable == ident.invocation_path
    assert ident.approval_fingerprint[:12] in res.runtime_identity.environment_id


def test_two_venvs_sharing_base_python_have_distinct_fingerprints(tmp_path: Path) -> None:
    v1_py = _create_standard_venv(tmp_path / "venv_one")
    v2_py = _create_standard_venv(tmp_path / "venv_two")

    id1 = build_python_interpreter_identity(v1_py)
    id2 = build_python_interpreter_identity(v2_py)
    assert id1.invocation_path != id2.invocation_path
    assert id1.venv_root != id2.venv_root
    assert id1.approval_fingerprint != id2.approval_fingerprint


def test_missing_or_broken_interpreter_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "no_such_python"
    with pytest.raises(ProviderUnavailableError):
        build_python_interpreter_identity(missing)

    if os.name != "nt":
        broken = tmp_path / "broken_python"
        broken.symlink_to(tmp_path / "nonexistent_target")
        with pytest.raises(ProviderUnavailableError):
            build_python_interpreter_identity(broken)


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink target retargeting test")
def test_symlink_target_change_invalidates_approval_fingerprint(tmp_path: Path) -> None:
    t1 = tmp_path / "target1.py"
    t2 = tmp_path / "target2.py"
    t1.write_text("#!/bin/sh\n", encoding="utf-8")
    t2.write_text("#!/bin/sh\n", encoding="utf-8")
    link = tmp_path / "python"
    link.symlink_to(t1)
    fp1 = build_python_interpreter_identity(link).approval_fingerprint

    link.unlink()
    link.symlink_to(t2)
    fp2 = build_python_interpreter_identity(link).approval_fingerprint
    assert fp1 != fp2
