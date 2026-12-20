"""25-point synthetic qualification suite for UTAVO v1.4.0 Durable Dogfood Engine (U-01..U-06, L-01)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from utavo.cli.main import app as cli_app
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.durable_store import DurableDogfoodStore
from utavo.dogfood.evidence import export_run_evidence_zip
from utavo.dogfood.models import (
    CleanupState,
    DogfoodAssertion,
    DogfoodEvidencePolicy,
    DogfoodExecutionConfig,
    DogfoodScenario,
    DogfoodScope,
    DogfoodStep,
    DogfoodTarget,
    DogfoodVerdict,
    InteractionAuthorityLevel,
    LaunchLane,
    RunLifecycleState,
)
from utavo.dogfood.service import DogfoodService
from utavo.execution.ulvo_runner import UlvoExecutionSession
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import _EXECUTION_TOOLS, UtavoMcpServer
from utavo.persistence.database import Database


def _make_sleep_scenario(sc_id: str, seconds: float = 2.0) -> DogfoodScenario:
    return DogfoodScenario(
        id=sc_id,
        name=f"Sleep {sc_id}",
        target=DogfoodTarget(product="Synthetic", executable=sys.executable),
        execution=DogfoodExecutionConfig(
            provider="cli",
            timeout_seconds=20.0,
            step_timeout_seconds=15.0,
            session_mode="observation_only",
        ),
        scope=DogfoodScope(authority_level=InteractionAuthorityLevel.READ_ONLY),
        steps=[DogfoodStep(id="s1", action="sleep", params={"seconds": seconds})],
        assertions=[],
    )


def test_01_run_persisted_before_first_side_effect(tmp_path: Path):
    db_path = tmp_path / "t01.db"
    svc = DogfoodService(Database(db_path))
    sc = _make_sleep_scenario("t01-sc", seconds=1.5)
    svc.register_scenario(sc.model_dump(mode="json"))
    svc.approve_scenario("t01-sc", approved_by="qual")
    run_id = "dfrun-t01"
    t = threading.Thread(target=svc.run_scenario, kwargs={"scenario_id": "t01-sc", "run_id": run_id, "disposable_base": tmp_path / "disp"})
    t.start()
    r_run = None
    r_lc = None
    deadline = time.monotonic() + 1.35
    while time.monotonic() < deadline:
        if db_path.exists():
            con = sqlite3.connect(str(db_path))
            try:
                r_run = con.execute("SELECT run_id, verdict FROM dogfood_runs WHERE run_id = ?", (run_id,)).fetchone()
                r_lc = con.execute("SELECT lifecycle_state, worker_pid FROM dogfood_run_lifecycle WHERE run_id = ?", (run_id,)).fetchone()
            except sqlite3.OperationalError:
                pass
            finally:
                con.close()
        if r_run is not None and r_lc is not None:
            break
        time.sleep(0.05)
    t.join(timeout=10)
    assert r_run is not None
    assert r_lc is not None and r_lc[0] in {"STARTING", "RUNNING"} and r_lc[1] == os.getpid()


def test_02_cross_process_durable_cancel(tmp_path: Path):
    db_path = tmp_path / "t02.db"
    svc = DogfoodService(Database(db_path))
    sc = _make_sleep_scenario("t02-sc", seconds=6.0)
    svc.register_scenario(sc.model_dump(mode="json"))
    svc.approve_scenario("t02-sc", approved_by="qual")
    run_id = "dfrun-t02"
    result_box = {}

    def _run():
        result_box["run"] = svc.run_scenario("t02-sc", run_id=run_id, disposable_base=tmp_path / "disp")

    t = threading.Thread(target=_run)
    t.start()
    time.sleep(0.4)
    code = (
        "import json; from pathlib import Path; "
        "from utavo.persistence.database import Database; from utavo.dogfood.service import DogfoodService; "
        f"svc = DogfoodService(Database(Path(r'{db_path}'))); "
        f"print(json.dumps(svc.cancel_run('{run_id}', reason='external_test')))"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    cancel_res = json.loads(proc.stdout.strip())
    assert cancel_res["cancel_signalled"] is True
    assert cancel_res["durable"] is True
    t.join(timeout=10)
    run = result_box["run"]
    assert run.verdict == DogfoodVerdict.CANCELLED
    assert run.lifecycle_state == RunLifecycleState.CANCELLED
    assert run.cleanup_state == CleanupState.CLEANUP_CONFIRMED
    assert run.duration_ms < 5000.0


def test_03_cancel_duplicate_idempotent(tmp_path: Path):
    store = DurableDogfoodStore(tmp_path / "t03.db")
    store.create_lifecycle(run_id="r-dup", scenario_id="sc", evidence_dir=tmp_path)
    store.update_lifecycle("r-dup", lifecycle_state=RunLifecycleState.RUNNING)
    first = store.request_cancel("r-dup")
    second = store.request_cancel("r-dup")
    assert first["cancel_signalled"] is True and first["already_requested"] is False
    assert second["cancel_signalled"] is True and second["already_requested"] is True
    assert second["status"] == "cancel_already_requested"


def test_04_cancel_terminal_run_rejected(tmp_path: Path):
    store = DurableDogfoodStore(tmp_path / "t04.db")
    store.create_lifecycle(run_id="r-term", scenario_id="sc", evidence_dir=tmp_path)
    store.update_lifecycle("r-term", lifecycle_state=RunLifecycleState.COMPLETED)
    res = store.request_cancel("r-term")
    assert res["cancel_signalled"] is False
    assert res["status"] == "already_terminal"


def test_05_cancel_unknown_run_not_found(tmp_path: Path):
    store = DurableDogfoodStore(tmp_path / "t05.db")
    res = store.request_cancel("dfrun-does-not-exist")
    assert res["cancel_signalled"] is False
    assert res["status"] == "not_found"


def test_06_action_intent_and_receipt_journal(tmp_path: Path):
    db_path = tmp_path / "t06.db"
    svc = DogfoodService(Database(db_path))
    sc = DogfoodScenario(
        id="t06-sc",
        name="Journal",
        target=DogfoodTarget(product="Synthetic", executable=sys.executable),
        execution=DogfoodExecutionConfig(provider="cli", session_mode="observation_only"),
        scope=DogfoodScope(authority_level=InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION),
        steps=[
            DogfoodStep(id="w1", action="write_disposable_file", params={"relative_path": "a.txt", "content": "ok"}),
            DogfoodStep(id="s2", action="sleep", params={"seconds": 0.05}),
        ],
        assertions=[],
    )
    svc.register_scenario(sc.model_dump(mode="json"))
    svc.approve_scenario("t06-sc", approved_by="qual")
    run = svc.run_scenario("t06-sc", disposable_base=tmp_path / "disp")
    st = svc.get_run_status(run.run_id)
    assert st is not None
    journal = st["action_journal"]
    assert len(journal) == 2
    assert all(j["journal_state"] == "RECEIPT_RECORDED" for j in journal)
    assert [j["step_id"] for j in journal] == ["w1", "s2"]


def test_07_and_08_real_worker_kill_and_conservative_reconciliation(tmp_path: Path):
    db_path = tmp_path / "t07.db"
    svc = DogfoodService(Database(db_path))
    sc = _make_sleep_scenario("t07-sc", seconds=12.0)
    svc.register_scenario(sc.model_dump(mode="json"))
    svc.approve_scenario("t07-sc", approved_by="qual")
    run_id = "dfrun-killed-worker"
    worker_code = (
        "from pathlib import Path; "
        "from utavo.persistence.database import Database; from utavo.dogfood.service import DogfoodService; "
        f"svc = DogfoodService(Database(Path(r'{db_path}'))); "
        f"svc.run_scenario('t07-sc', run_id='{run_id}', disposable_base=Path(r'{tmp_path / 'disp'}'))"
    )
    proc = subprocess.Popen([sys.executable, "-c", worker_code])
    try:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            st = svc.get_run_status(run_id)
            if (
                st
                and st["lifecycle_state"] == "RUNNING"
                and any(a.get("journal_state") != "RECEIPT_RECORDED" for a in st.get("action_journal", []))
            ):
                break
            time.sleep(0.05)
        assert st is not None and st["worker_alive"] is True
        assert any(a.get("journal_state") != "RECEIPT_RECORDED" for a in st.get("action_journal", [])), f"Worker never journaled dispatched step before kill: {st}" 
        proc.kill()
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()

    st_after = svc.get_run_status(run_id)
    assert st_after is not None
    assert st_after["worker_alive"] is False
    assert st_after["needs_reconciliation"] is True

    rec = svc.reconcile_run(run_id)
    assert rec["reconciled"] is True
    assert rec["auto_replayed"] is False
    assert rec["new_lifecycle_state"] == RunLifecycleState.INTERRUPTED.value
    assert len(rec["unfinished_actions"]) >= 1
    ev_dir = Path(st_after["evidence_dir"])
    assert (ev_dir / "reconciliation_report.json").is_file()


def test_09_reconciliation_with_residual_pid_marks_unconfirmed(tmp_path: Path):
    db_path = tmp_path / "t09.db"
    store = DurableDogfoodStore(db_path)
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        store.create_lifecycle(run_id="r-res", scenario_id="sc", evidence_dir=tmp_path, worker_pid=99999991, worker_pid_creation_time="1")
        store.update_lifecycle("r-res", lifecycle_state=RunLifecycleState.RUNNING, owned_pids=[sleeper.pid])
        rec = store.reconcile_interrupted_run("r-res")
        assert rec["reconciled"] is True
        assert rec["new_lifecycle_state"] == RunLifecycleState.RECONCILIATION_REQUIRED.value
        assert rec["cleanup_state"] == CleanupState.CLEANUP_UNCONFIRMED.value
        assert sleeper.pid in (rec["residual_pids"] + rec.get("unverified_pids", []))
    finally:
        sleeper.kill()
        sleeper.wait(timeout=5)


def test_10_and_11_reattach_and_list_active_runs(tmp_path: Path):
    db_path = tmp_path / "t10.db"
    svc = DogfoodService(Database(db_path))
    svc.store.create_lifecycle(run_id="r-act", scenario_id="sc", evidence_dir=tmp_path)
    svc.store.update_lifecycle("r-act", lifecycle_state=RunLifecycleState.RUNNING)
    active = svc.list_active_runs()
    assert any(a["run_id"] == "r-act" for a in active)
    reatt = svc.reattach_run("r-act")
    assert reatt["reattached"] is True
    assert reatt["auto_replayed"] is False
    assert reatt["status"]["run_id"] == "r-act"


def test_12_ulvo_close_nonzero_preserves_id(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_12"
    fake = subprocess.CompletedProcess(args=["ulvo"], returncode=1, stdout="", stderr="busy")
    with patch("utavo.execution.ulvo_runner.subprocess.run", return_value=fake):
        rep = sess.close()
    assert sess.session_id == "sess_12"
    assert sess.cleanup_state == "CLEANUP_UNCONFIRMED"
    assert rep["cleanup_state"] == "CLEANUP_UNCONFIRMED"


def test_13_ulvo_close_timeout_preserves_id(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_13"
    with patch("utavo.execution.ulvo_runner.subprocess.run", side_effect=subprocess.TimeoutExpired("ulvo", 5)):
        rep = sess.close()
    assert sess.session_id == "sess_13"
    assert sess.cleanup_state == "CLEANUP_UNCONFIRMED"
    assert "exception" in (rep.get("error") or "")


def test_14_ulvo_close_malformed_json_preserves_id(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_14"
    fake = subprocess.CompletedProcess(args=["ulvo"], returncode=0, stdout="{bad json", stderr="")
    with patch("utavo.execution.ulvo_runner.subprocess.run", return_value=fake):
        sess.close()
    assert sess.session_id == "sess_14"
    assert sess.cleanup_state == "CLEANUP_UNCONFIRMED"


def test_15_ulvo_close_retained_or_non_success_verdict_preserves_id(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_15"
    payload = json.dumps({"session_id": "sess_15", "cleanup_verdict": "RETAINED_LOCKED", "retained_instances": ["inst_1"], "retention_reason": "file_lock"})
    fake = subprocess.CompletedProcess(args=["ulvo"], returncode=0, stdout=payload, stderr="")
    with patch("utavo.execution.ulvo_runner.subprocess.run", return_value=fake):
        sess.close()
    assert sess.session_id == "sess_15"
    assert sess.cleanup_state == "CLEANUP_UNCONFIRMED"


def test_16_ulvo_close_still_present_in_session_ls_preserves_id(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_16"
    close_ok = subprocess.CompletedProcess(
        args=["ulvo"], returncode=0,
        stdout=json.dumps({"session_id": "sess_16", "cleanup_verdict": "RECLAIMED_SUCCESS", "retained_instances": []}),
        stderr="",
    )
    ls_still = subprocess.CompletedProcess(
        args=["ulvo"], returncode=0,
        stdout=json.dumps([{"session_id": "sess_16", "status": "ACTIVE"}]),
        stderr="",
    )
    with patch("utavo.execution.ulvo_runner.subprocess.run", side_effect=[close_ok, ls_still]):
        rep = sess.close()
    assert sess.session_id == "sess_16"
    assert sess.cleanup_state == "CLEANUP_UNCONFIRMED"
    assert rep["post_close_verified"] is False


def test_17_ulvo_close_confirmed_and_idempotent_retry(tmp_path: Path):
    sess = UlvoExecutionSession(ulvo_bin="ulvo", ulvo_env={}, project_root=tmp_path, evidence_dir=tmp_path)
    sess.session_id = "sess_17"
    close_ok = subprocess.CompletedProcess(
        args=["ulvo"], returncode=0,
        stdout=json.dumps({"session_id": "sess_17", "cleanup_verdict": "RECLAIMED_SUCCESS", "retained_instances": []}),
        stderr="",
    )
    ls_empty = subprocess.CompletedProcess(args=["ulvo"], returncode=0, stdout="[]", stderr="")
    with patch("utavo.execution.ulvo_runner.subprocess.run", side_effect=[close_ok, ls_empty]):
        rep = sess.close()
    assert sess.session_id is None
    assert sess.last_closed_session_id == "sess_17"
    assert sess.cleanup_state == "CLEANUP_CONFIRMED"
    assert rep["post_close_verified"] is True


def test_18_launch_lanes_distinct_representation():
    c1 = DogfoodExecutionConfig(provider="desktop", launch_lane=LaunchLane.ULVO_SOURCE_LAUNCH)
    c2 = DogfoodExecutionConfig(provider="desktop", launch_lane=LaunchLane.FROZEN_PACKAGED_LAUNCH)
    c3 = DogfoodExecutionConfig(provider="desktop", launch_lane=LaunchLane.INSTALLED_APPLICATION_LAUNCH)
    assert len({c1.launch_lane, c2.launch_lane, c3.launch_lane}) == 3


def test_19_preflight_blocks_ulvo_source_without_manifest(tmp_path: Path):
    prov = WindowsDesktopProvider()
    sc = DogfoodScenario(
        id="t19-ulvo",
        name="ULVO Missing Manifest",
        target=DogfoodTarget(product="AstraRun", executable=sys.executable, repository_path=str(tmp_path)),
        execution=DogfoodExecutionConfig(
            provider="desktop",
            launch_lane=LaunchLane.ULVO_SOURCE_LAUNCH,
            ulvo_project_root=str(tmp_path),
            session_mode="observation_only",
        ),
        steps=[DogfoodStep(id="s1", action="sleep", params={"seconds": 0.1})],
    )
    rep = prov.preflight_scenario_capabilities(sc)
    assert rep["allowed"] is False
    assert any("manifest.toml" in r or "ulvo" in r.lower() for r in rep["blocked_reasons"])


def test_20_preflight_blocks_unsupported_http_and_flags_scrollback_degraded():
    prov = WindowsDesktopProvider()
    sc = DogfoodScenario(
        id="t20-cap",
        name="Cap Preflight",
        target=DogfoodTarget(product="AstraRun", executable=sys.executable),
        execution=DogfoodExecutionConfig(provider="desktop", session_mode="observation_only"),
        steps=[
            DogfoodStep(id="s1", action="observe_scrollback"),
            DogfoodStep(id="s2", action="http_request", params={"url": "http://127.0.0.1:9/"}),
        ],
    )
    rep = prov.preflight_scenario_capabilities(sc)
    assert rep["allowed"] is False
    assert any("http_request" in r for r in rep["blocked_reasons"])
    assert any("observe_scrollback" in w for w in rep["degraded_warnings"])


def test_21_and_22_privacy_export_omissions_and_attribution(tmp_path: Path):
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "screenshots").mkdir()
    good_shot = ev / "screenshots" / "good.png"
    bad_scope_shot = ev / "screenshots" / "desktop_leak.png"
    wrong_run_shot = ev / "screenshots" / "other_run.png"
    for p in (good_shot, bad_scope_shot, wrong_run_shot):
        p.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    run_payload = {
        "run_id": "run-A",
        "screenshots": [
            {"run_id": "run-A", "capture_scope": "target_window", "file_path": str(good_shot)},
            {"run_id": "run-A", "capture_scope": "full_desktop", "file_path": str(bad_scope_shot)},
            {"run_id": "run-B", "capture_scope": "target_window", "file_path": str(wrong_run_shot)},
        ],
    }
    (ev / "run.json").write_text(json.dumps(run_payload), encoding="utf-8")
    (ev / "prod.db").write_bytes(b"SQLite format 3\x00")
    (ev / "model.gguf").write_bytes(b"GGUF\x00")
    (ev / "api_token.txt").write_text("secret", encoding="utf-8")
    out_zip = tmp_path / "exported.zip"
    res = export_run_evidence_zip(ev, out_zip, expected_run_id="run-A")
    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        omissions_doc = json.loads(zf.read("EXPORT_OMISSIONS.json").decode("utf-8"))
    assert "run.json" in names
    assert "screenshots/good.png" in names
    assert "EXPORT_OMISSIONS.json" in names
    assert "SHA256SUMS.txt" in names
    for forbidden in ("prod.db", "model.gguf", "api_token.txt", "screenshots/desktop_leak.png", "screenshots/other_run.png"):
        assert forbidden not in names
    assert omissions_doc["omitted_count"] == 5
    assert res["verified_sha256_entries"] >= 3


def test_23_flight_recorder_writes_correlation_map(tmp_path: Path):
    db_path = tmp_path / "t23.db"
    svc = DogfoodService(Database(db_path))
    sc = _make_sleep_scenario("t23-sc", seconds=0.05)
    svc.register_scenario(sc.model_dump(mode="json"))
    svc.approve_scenario("t23-sc", approved_by="qual")
    run = svc.run_scenario("t23-sc", disposable_base=tmp_path / "disp")
    cmap_path = Path(run.evidence_dir) / "correlation_map.json"
    assert cmap_path.is_file()
    cmap = json.loads(cmap_path.read_text(encoding="utf-8"))
    assert cmap["run_id"] == run.run_id
    assert len(cmap["steps"]) == 1


def test_24_mcp_read_only_boundary_preserved(tmp_path: Path):
    assert "dogfood_reconcile_run" in _EXECUTION_TOOLS
    assert "dogfood_run_status" not in _EXECUTION_TOOLS
    assert "dogfood_list_active_runs" not in _EXECUTION_TOOLS
    assert "dogfood_reattach_run" not in _EXECUTION_TOOLS
    srv = UtavoMcpServer(AgentGateway(Database(tmp_path / "t24.db")), allow_execution=False)
    res_list = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "dogfood_list_active_runs", "arguments": {}}}))
    assert "error" not in res_list
    res_rec = srv.handle_message(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "dogfood_reconcile_run", "arguments": {"run_id": "x"}}}))
    # Execution tool blocked when allow_execution=False
    body_text = json.dumps(res_rec)
    assert "allow-execution" in body_text.lower() or "forbidden" in body_text.lower() or "denied" in body_text.lower() or "error" in body_text.lower()


def test_25_cli_durable_lifecycle_commands(tmp_path: Path):
    db_path = tmp_path / "t25.db"
    store = DurableDogfoodStore(db_path)
    store.create_lifecycle(run_id="r-cli", scenario_id="sc", evidence_dir=tmp_path, worker_pid=99999992, worker_pid_creation_time="1")
    store.update_lifecycle("r-cli", lifecycle_state=RunLifecycleState.RUNNING)
    runner = CliRunner()
    r1 = runner.invoke(cli_app, ["--db-path", str(db_path), "dogfood", "active-runs", "--json"])
    assert r1.exit_code == 0, r1.output
    assert "r-cli" in r1.output
    r2 = runner.invoke(cli_app, ["--db-path", str(db_path), "dogfood", "run-status", "r-cli", "--json"])
    assert r2.exit_code == 0, r2.output
    assert '"needs_reconciliation": true' in r2.output
    r3 = runner.invoke(cli_app, ["--db-path", str(db_path), "dogfood", "reconcile", "r-cli", "--json"])
    assert r3.exit_code == 0, r3.output
    assert '"auto_replayed": false' in r3.output




