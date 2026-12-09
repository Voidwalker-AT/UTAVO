"""Adversarial regression tests for Phase 1 cross-project ULVO session isolation."""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
from pathlib import Path

import pytest

from utavo.execution.ulvo_agent_client import FailureClassification, UlvoNativeAgentClient

ULVO_BIN = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
SKIP_NO_ULVO = pytest.mark.skipif(not ULVO_BIN or not Path(ULVO_BIN).exists(), reason="ULVO binary unavailable")


def _make_ulvo_project(base: Path, name: str, py_ver: str = "3.13", reqs: str = "", model_code: str = "") -> Path:
    proj = base / name
    proj.mkdir(parents=True, exist_ok=True)
    (proj / ".ulvo").mkdir(exist_ok=True)
    manifest = f'schema_version = 1\n\n[runtimes]\npython = "{py_ver}"\n'
    if reqs:
        (proj / "requirements.txt").write_text(reqs, encoding="utf-8")
        manifest += '\n[python]\nmanager = "uv"\nrequirements = ["requirements.txt"]\n'
    (proj / ".ulvo" / "manifest.toml").write_text(manifest, encoding="utf-8")
    if model_code:
        (proj / "model.py").write_text(model_code, encoding="utf-8")
    return proj


@SKIP_NO_ULVO
def test_1_identically_named_modules_isolated_across_projects(tmp_path: Path):
    """Fixture 1: Two projects with identically named model.py execute their own implementations."""
    p_a = _make_ulvo_project(tmp_path, "proj_a", model_code='TAG = "PROJECT_A_IMPL"\n')
    p_b = _make_ulvo_project(tmp_path, "proj_b", model_code='TAG = "PROJECT_B_IMPL"\n')
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    cmd = ["python", "-c", "import model, json; print(json.dumps({'tag': model.TAG, 'file': model.__file__}))"]
    res_a = client.run_scoped_probes(p_a, [cmd], prep_timeout_seconds=60.0, exec_timeout_seconds=30.0)[0]
    res_b = client.run_scoped_probes(p_b, [cmd], prep_timeout_seconds=60.0, exec_timeout_seconds=30.0)[0]
    assert res_a.ok and res_b.ok
    out_a = json.loads(res_a.stdout.strip().splitlines()[-1])
    out_b = json.loads(res_b.stdout.strip().splitlines()[-1])
    assert out_a["tag"] == "PROJECT_A_IMPL"
    assert out_b["tag"] == "PROJECT_B_IMPL"
    assert res_a.session_id != res_b.session_id
    assert res_a.receipt["native_ulvo_receipt"]["schema_version"] == "ulvo.execution_receipt.v1"
    assert res_b.receipt["native_ulvo_receipt"]["schema_version"] == "ulvo.execution_receipt.v1"


@SKIP_NO_ULVO
def test_2_incompatible_dependency_specs_produce_distinct_hashes_and_reject_reuse(tmp_path: Path):
    """Fixture 2: Two projects with different specs have distinct spec_hash and cannot share a session."""
    p_a = _make_ulvo_project(tmp_path, "dep_a", py_ver="3.13")
    p_b = _make_ulvo_project(tmp_path, "dep_b", py_ver="3.11")
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    sa = client.start_session(p_a, prep_timeout_seconds=60.0)
    assert sa["ok"]
    sid_a = sa["session_id"]
    try:
        # Attempting to reuse proj_a's session on proj_b MUST be rejected
        res = client.run_scoped_probes(p_b, [["python", "-c", "print(1)"]], reuse_session_id=sid_a)[0]
        assert res.ok is False
        assert res.failure_classification == FailureClassification.SESSION_ISOLATION_VIOLATION
        assert "Cross-project session reuse rejected" in res.stderr
    finally:
        client.close_session(sid_a)


@SKIP_NO_ULVO
def test_3_session_id_belonging_to_another_project_rejected(tmp_path: Path):
    """Fixture 3: Passing another project's active session ID is explicitly rejected."""
    p_owner = _make_ulvo_project(tmp_path, "owner_proj")
    p_other = _make_ulvo_project(tmp_path, "other_proj")
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    s = client.start_session(p_owner, prep_timeout_seconds=60.0)
    assert s["ok"]
    sid = s["session_id"]
    try:
        chk = client.validate_session_binding(session_id=sid, project_root=p_other)
        assert chk["ok"] is False
        assert "Cross-project" in chk["reason"]
    finally:
        client.close_session(sid)


@SKIP_NO_ULVO
def test_4_stale_session_id_rejected(tmp_path: Path):
    """Fixture 4: A stale/closed or nonexistent session ID is rejected."""
    p = _make_ulvo_project(tmp_path, "stale_proj")
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    res = client.run_scoped_probes(p, [["python", "-c", "print(1)"]], reuse_session_id="sess_stale_nonexistent_999")[0]
    assert res.ok is False
    assert res.failure_classification == FailureClassification.SESSION_ISOLATION_VIOLATION
    assert "Stale or unknown" in res.stderr


@SKIP_NO_ULVO
def test_5_mismatched_runtime_identity_or_spec_hash_rejected(tmp_path: Path):
    """Fixture 5: Validating an active session against mismatched runtime_executable or spec_hash fails."""
    p = _make_ulvo_project(tmp_path, "rt_proj")
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    s = client.start_session(p, prep_timeout_seconds=60.0)
    assert s["ok"]
    sid = s["session_id"]
    try:
        chk_rt = client.validate_session_binding(
            session_id=sid, project_root=p, expected_runtime_executable=r"C:\nonexistent\python39\python.exe"
        )
        assert chk_rt["ok"] is False
        assert "runtime_executable mismatch" in chk_rt["reason"]

        chk_sh = client.validate_session_binding(
            session_id=sid, project_root=p, expected_spec_hash="0" * 64
        )
        assert chk_sh["ok"] is False
        assert "spec_hash mismatch" in chk_sh["reason"]
    finally:
        client.close_session(sid)


@SKIP_NO_ULVO
def test_6_concurrent_qualification_of_independent_projects(tmp_path: Path):
    """Fixture 6: Concurrent scoped execution of two independent projects remains fully isolated."""
    p1 = _make_ulvo_project(tmp_path, "conc_1", model_code='VAL = 101\n')
    p2 = _make_ulvo_project(tmp_path, "conc_2", model_code='VAL = 202\n')
    client = UlvoNativeAgentClient(ulvo_bin=ULVO_BIN)
    cmd = ["python", "-c", "import model; print(model.VAL)"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(client.run_scoped_probes, p1, [cmd], 60.0, 30.0)
        f2 = pool.submit(client.run_scoped_probes, p2, [cmd], 60.0, 30.0)
        r1 = f1.result()[0]
        r2 = f2.result()[0]

    assert r1.ok and r2.ok
    assert r1.stdout.strip().splitlines()[-1] == "101"
    assert r2.stdout.strip().splitlines()[-1] == "202"
    assert r1.session_id != r2.session_id
