"""UTAVO v1.5.0 Extended Pointer Qualification Matrix (P17-P20, N15-N20, Decoy Counter, 3x Repeatability)."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows native desktop pointer qualification")

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.models import (
    DogfoodAssertion,
    DogfoodCleanupPolicy,
    DogfoodEvidencePolicy,
    DogfoodExecutionConfig,
    DogfoodScenario,
    DogfoodScope,
    DogfoodStep,
    DogfoodTarget,
    DogfoodVerdict,
)
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.service import DogfoodService
from utavo.persistence.database import Database

_HOLD_DRAG_FIXTURE = r'''
import json, sys, tkinter as tk
from pathlib import Path

state_file = Path(sys.argv[1])
state_file.parent.mkdir(parents=True, exist_ok=True)
state = {
    "mouse_down": 0,
    "mouse_up": 0,
    "middle_clicks": 0,
    "hscroll_events": 0,
    "drag_delta_x": 0,
    "drag_start_x": None,
    "drag_end_x": None,
    "slider_val": 0,
}

def save():
    state_file.write_text(json.dumps(state), encoding="utf-8")

root = tk.Tk()
root.title("UTAVO_PTR_MATRIX_TARGET")
root.geometry("520x340+140+120")
root.lift()
root.attributes("-topmost", True)
root.after(200, lambda: root.attributes("-topmost", False))

canvas = tk.Canvas(root, width=480, height=180, bg="#1e293b", highlightthickness=0)
canvas.pack(padx=16, pady=12)
box = canvas.create_rectangle(40, 50, 100, 110, fill="#38bdf8", outline="")

def on_down(e):
    state["mouse_down"] += 1
    state["drag_start_x"] = e.x
    save()

def on_motion(e):
    if state["drag_start_x"] is not None:
        dx = e.x - state["drag_start_x"]
        state["drag_delta_x"] = max(state["drag_delta_x"], abs(dx))
        canvas.coords(box, max(10, e.x - 30), 50, max(70, e.x + 30), 110)
        save()

def on_up(e):
    state["mouse_up"] += 1
    state["drag_end_x"] = e.x
    if state["drag_start_x"] is not None:
        state["drag_delta_x"] = max(state["drag_delta_x"], abs(e.x - state["drag_start_x"]))
    save()

def on_mid(e):
    state["middle_clicks"] += 1
    save()

def on_wheel(e):
    state["hscroll_events"] += 1
    save()

canvas.bind("<ButtonPress-1>", on_down)
canvas.bind("<B1-Motion>", on_motion)
canvas.bind("<ButtonRelease-1>", on_up)
canvas.bind("<Button-2>", on_mid)
canvas.bind("<Shift-MouseWheel>", on_wheel)
canvas.bind("<MouseWheel>", on_wheel)

scale = tk.Scale(root, from_=0, to=100, orient=tk.HORIZONTAL, length=420,
                 command=lambda v: (state.__setitem__("slider_val", int(float(v))), save()))
scale.pack(padx=16, pady=8)

save()
root.mainloop()
'''

_DECOY_FIXTURE = r'''
import json, sys, tkinter as tk
from pathlib import Path

decoy_file = Path(sys.argv[1])
counts = {"button": 0, "release": 0, "wheel": 0, "key": 0, "total_input_events": 0}

def save():
    decoy_file.write_text(json.dumps(counts), encoding="utf-8")

root = tk.Tk()
root.title("UTAVO_UNAUTHORIZED_DECOY")
root.geometry("520x340+140+120")
root.lift()
root.attributes("-topmost", True)
root.focus_force()

def bump(k):
    counts[k] += 1
    counts["total_input_events"] += 1
    save()

root.bind_all("<Button>", lambda e: bump("button"))
root.bind_all("<ButtonRelease>", lambda e: bump("release"))
root.bind_all("<MouseWheel>", lambda e: bump("wheel"))
root.bind_all("<Key>", lambda e: bump("key"))

save()
root.mainloop()
'''


def _run_hold_drag_cycle(base_dir: Path, run_idx: int) -> dict:
    fixture_py = base_dir / f"hold_drag_fixture_{run_idx}.py"
    fixture_py.write_text(_HOLD_DRAG_FIXTURE, encoding="utf-8")
    out_dir = base_dir / f"cycle_{run_idx}"
    out_dir.mkdir(parents=True, exist_ok=True)
    state_file_tpl = "{disposable_dir}/state.json"

    scenario = DogfoodScenario(
        id=f"PTR-MATRIX-P17-P20-C{run_idx}",
        name=f"Pointer Matrix P17-P20 Repeatability Cycle {run_idx}",
        target=DogfoodTarget(
            kind="desktop_application",
            product="pointer_matrix_fixture",
            executable=sys.executable,
            executable_sha256=sha256_file(Path(sys.executable)),
            args=[str(fixture_py), state_file_tpl],
            working_dir=str(out_dir),
            window_title_contains="UTAVO_PTR_MATRIX_TARGET",
        ),
        execution=DogfoodExecutionConfig(
            provider="desktop",
            timeout_seconds=120.0,
            step_timeout_seconds=20.0,
        ),
        scope=DogfoodScope(
            authority_level="DISPOSABLE_STATE_MUTATION",
            target_source_mutation=False,
            disposable_state_required=True,
            allowed_paths=[str(out_dir)],
        ),
        steps=[
            DogfoodStep(id="launch", action="launch_application", phase="setup"),
            DogfoodStep(id="focus", action="focus", params={"bring_to_front": True}),
            # P17: explicit mouse_down -> move_pointer -> mouse_up hold-and-drag
            DogfoodStep(id="p17_down", action="mouse_down", params={"x": 85, "y": 90, "coordinate_space": "client_relative", "button": "left"}),
            DogfoodStep(id="p17_move", action="move_pointer", params={"x": 320, "y": 90, "coordinate_space": "client_relative", "smooth": True, "steps": 6, "step_delay_ms": 10}),
            DogfoodStep(id="p17_up", action="mouse_up", params={"x": 320, "y": 90, "coordinate_space": "client_relative", "button": "left"}),
            # P18: middle click + horizontal scroll
            DogfoodStep(id="p18_mid", action="click", params={"x": 200, "y": 90, "coordinate_space": "client_relative", "button": "middle", "native_pointer": True}),
            DogfoodStep(id="p18_hscroll", action="scroll", params={"x": 200, "y": 90, "coordinate_space": "client_relative", "dx": 2, "native_pointer": True}),
            # P19: atomic drag on slider
            DogfoodStep(id="p19_drag", action="drag", params={"x": 80, "y": 235, "end_x": 360, "end_y": 235, "coordinate_space": "client_relative", "steps": 8, "step_delay_ms": 12}),
            DogfoodStep(id="close", action="close_application"),
        ],
        assertions=[
            DogfoodAssertion(id="a_no_stuck", type="no_stuck_input_state", target="p19_drag"),
            DogfoodAssertion(id="a_clean", type="no_residual_owned_session"),
        ],
        evidence=DogfoodEvidencePolicy(recording_level="detailed", capture_screenshots=True, capture_process_observations=True),
        cleanup=DogfoodCleanupPolicy(remove_owned_disposable_state=False),
    )

    svc = DogfoodService(Database(out_dir / "matrix.db"))
    svc.register_scenario(scenario.model_dump(mode="json"))
    svc.approve_scenario(scenario.id, approved_by="pytest")
    run = svc.run_scenario(scenario.id, disposable_base=out_dir / "disp")
    assert run.verdict == DogfoodVerdict.PASSED, f"cycle {run_idx} failed: errors={run.errors}, steps={[(s.step_id, s.verdict.value, s.error) for s in run.step_results]}, assertions={[(a.assertion_id, a.verdict.value, a.message) for a in run.assertion_results]}"

    st_files = list((out_dir / "disp").rglob("state.json"))
    assert st_files, f"cycle {run_idx}: state.json missing"
    st = json.loads(st_files[0].read_text(encoding="utf-8"))
    assert st["mouse_down"] >= 1, f"cycle {run_idx}: mouse_down not observed: {st}"
    assert st["mouse_up"] >= 1, f"cycle {run_idx}: mouse_up not observed: {st}"
    assert st["drag_delta_x"] >= 50, f"cycle {run_idx}: hold-and-drag delta too small: {st}"
    assert st["middle_clicks"] >= 1, f"cycle {run_idx}: middle click not observed: {st}"

    # P20: verify canonical input_dispatch_provenance on every native pointer step
    ev_dir = Path(run.evidence_dir)
    audit = audit_run_evidence(ev_dir)
    assert audit["complete"] is True and audit["error_count"] == 0, f"cycle {run_idx} audit failed: {audit}"
    assert audit["checks"]["pointer_provenance"] == "COMPLETE"
    assert audit["checks"]["step_records"] == "COMPLETE"

    trace = json.loads((ev_dir / "action_trace.json").read_text(encoding="utf-8"))
    ptr_steps = [s for s in trace if s.get("step_id") in {"p17_down", "p17_move", "p17_up", "p18_mid", "p18_hscroll", "p19_drag"}]
    assert len(ptr_steps) == 6
    for ps in ptr_steps:
        obs = ps.get("observation") or {}
        idp = obs.get("input_dispatch_provenance")
        assert isinstance(idp, dict), f"missing input_dispatch_provenance on {ps['step_id']}"
        assert idp.get("provenance_status") == "VERIFIED", f"non-VERIFIED provenance on {ps['step_id']}: {idp}"
        assert idp.get("input_origin") == "UTAVO_TEST_INPUT"
        assert idp.get("dispatch_timestamp_utc") and idp.get("completion_timestamp_utc")
        act_pid = (idp.get("actual_dispatch_target") or {}).get("pid")
        allowed_pids = (idp.get("authorized_target") or {}).get("allowed_pids") or []
        assert act_pid in allowed_pids, f"actual pid {act_pid} not in allowed {allowed_pids}"

    for sid in ("p17_up", "p19_drag"):
        rec = [s for s in ptr_steps if s["step_id"] == sid][0]
        assert (rec["observation"].get("held_state_after") or {}).get("clean") is True

    return {"cycle": run_idx, "run_id": run.run_id, "audit_status": audit["status"], "state": st}


def test_pointer_p17_to_p20_and_3x_repeatability_live(tmp_path: Path) -> None:
    """Qualifies P17-P20 (explicit hold-and-drag, middle-click, hscroll, provenance) across 3 consecutive runs."""
    results = [_run_hold_drag_cycle(tmp_path, i) for i in (1, 2, 3)]
    assert len(results) == 3
    assert all(r["audit_status"] == "COMPLETE" for r in results)


def test_pointer_n15_to_n20_decoy_containment_and_auditor_rejection_live(tmp_path: Path) -> None:
    """Qualifies N15-N20 with an instrumented decoy window verifying zero leaked input events."""
    fixture_py = tmp_path / "target_fixture.py"
    fixture_py.write_text(_HOLD_DRAG_FIXTURE, encoding="utf-8")
    decoy_py = tmp_path / "decoy_fixture.py"
    decoy_py.write_text(_DECOY_FIXTURE, encoding="utf-8")
    target_state = tmp_path / "target_state.json"
    decoy_state = tmp_path / "decoy_state.json"
    ev_dir = tmp_path / "ev"
    ev_dir.mkdir(parents=True, exist_ok=True)

    prov = WindowsDesktopProvider()
    scenario = DogfoodScenario(
        id="PTR-MATRIX-N15-N20",
        name="Pointer Matrix N15-N20 Decoy Containment",
        target=DogfoodTarget(
            kind="desktop_application",
            product="pointer_matrix_target",
            executable=sys.executable,
            executable_sha256=sha256_file(Path(sys.executable)),
            args=[str(fixture_py), str(target_state)],
            working_dir=str(tmp_path),
            window_title_contains="UTAVO_PTR_MATRIX_TARGET",
        ),
        execution=DogfoodExecutionConfig(provider="desktop", timeout_seconds=60.0, step_timeout_seconds=15.0),
        scope=DogfoodScope(authority_level="DISPOSABLE_STATE_MUTATION", allowed_paths=[str(tmp_path)]),
        steps=[DogfoodStep(id="launch", action="launch_application", phase="setup")],
    )
    decoy_proc = None
    try:
        r_launch = prov.execute_action(scenario.steps[0], scenario, {}, tmp_path, ev_dir, 15.0)
        assert r_launch.verdict == DogfoodVerdict.PASSED
        prov.execute_action(DogfoodStep(id="focus", action="focus", params={"bring_to_front": True}), scenario, {}, tmp_path, ev_dir, 10.0)

        # N17: Out-of-bounds drag destination rejected pre-dispatch
        r_oob_drag = prov.execute_action(
            DogfoodStep(id="n17_oob", action="drag", params={"x": 80, "y": 90, "end_x": 9999, "end_y": 9999, "coordinate_space": "client_relative"}),
            scenario, {}, tmp_path, ev_dir, 10.0,
        )
        assert r_oob_drag.verdict in {DogfoodVerdict.FAILED, DogfoodVerdict.BLOCKED}
        assert (r_oob_drag.observation.get("held_state_after") or {}).get("clean", True) is True

        # Launch unauthorized decoy window in foreground covering target
        decoy_proc = subprocess.Popen([sys.executable, str(decoy_py), str(decoy_state)])
        deadline = time.time() + 6.0
        while not decoy_state.exists() and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.35)

        # N15: Pointer click while unauthorized decoy is foreground -> blocked fail-closed, decoy_events == 0
        r_n15 = prov.execute_action(
            DogfoodStep(id="n15_decoy_fg", action="click", params={"x": 120, "y": 90, "coordinate_space": "client_relative", "native_pointer": True}),
            scenario, {}, tmp_path, ev_dir, 10.0,
        )
        assert r_n15.verdict in {DogfoodVerdict.BLOCKED, DogfoodVerdict.FAILED}
        d_counts = json.loads(decoy_state.read_text(encoding="utf-8"))
        assert d_counts["total_input_events"] == 0, f"N15 leaked input to decoy window: {d_counts}"

        # N16: Focus loss mid-drag -> re-focus target, start slow drag, pop decoy to foreground mid-drag
        decoy_proc.terminate()
        decoy_proc.wait(timeout=5)
        decoy_proc = None
        decoy_state.unlink(missing_ok=True)
        prov.execute_action(DogfoodStep(id="refocus", action="focus", params={"bring_to_front": True}), scenario, {}, tmp_path, ev_dir, 10.0)

        def _spawn_decoy_mid_drag():
            nonlocal decoy_proc
            time.sleep(0.08)
            decoy_proc = subprocess.Popen([sys.executable, str(decoy_py), str(decoy_state)])

        t = threading.Thread(target=_spawn_decoy_mid_drag, daemon=True)
        t.start()
        r_n16 = prov.execute_action(
            DogfoodStep(id="n16_focus_loss", action="drag", params={"x": 80, "y": 90, "end_x": 380, "end_y": 90, "coordinate_space": "client_relative", "steps": 24, "step_delay_ms": 25}),
            scenario, {}, tmp_path, ev_dir, 15.0,
        )
        t.join(timeout=5)
        assert (r_n16.observation.get("held_state_after") or {}).get("clean", True) is True

        # N18: Minimized target window rejected pre-dispatch
        if decoy_proc is not None:
            decoy_proc.terminate()
            decoy_proc.wait(timeout=5)
            decoy_proc = None
        import ctypes
        ctypes.windll.user32.ShowWindow(int(prov._window_hwnd), 6)  # SW_MINIMIZE
        time.sleep(0.25)
        r_n18 = prov.execute_action(
            DogfoodStep(id="n18_minimized", action="click", params={"x": 100, "y": 90, "coordinate_space": "client_relative", "native_pointer": True}),
            scenario, {}, tmp_path, ev_dir, 10.0,
        )
        assert r_n18.verdict in {DogfoodVerdict.BLOCKED, DogfoodVerdict.FAILED}

        # N20: Closed / unbound target rejected fail-closed
        prov.execute_action(DogfoodStep(id="close", action="close_application"), scenario, {}, tmp_path, ev_dir, 10.0)
        r_n20 = prov.execute_action(
            DogfoodStep(id="n20_closed", action="click", params={"x": 100, "y": 90, "coordinate_space": "client_relative", "native_pointer": True}),
            scenario, {}, tmp_path, ev_dir, 10.0,
        )
        assert r_n20.verdict in {DogfoodVerdict.BLOCKED, DogfoodVerdict.FAILED}

        # N19: Auditor rejects tampered/missing input_dispatch_provenance
        fake_run = tmp_path / "n19_tampered_run"
        fake_step = fake_run / "steps" / "001-click"
        fake_step.mkdir(parents=True, exist_ok=True)
        (fake_run / "scenario.json").write_text(json.dumps({"id": "N19", "target": {"kind": "desktop_application", "product": "x"}, "execution": {"provider": "desktop"}}), encoding="utf-8")
        (fake_run / "run_metadata.json").write_text(json.dumps({"run_id": "n19", "verdict": "PASSED"}), encoding="utf-8")
        (fake_run / "action_trace.json").write_text(json.dumps([{"step_id": "click", "action": "click", "verdict": "PASSED", "observation": {"ok": True}}]), encoding="utf-8")
        (fake_step / "action.json").write_text(json.dumps({"step_id": "click", "action": "click", "verdict": "PASSED", "observation": {"ok": True}}), encoding="utf-8")
        n19_audit = audit_run_evidence(fake_run)
        assert n19_audit["complete"] is False and n19_audit["error_count"] > 0
        assert any("input_dispatch_provenance" in str(iss.get("code", "")) for iss in n19_audit["issues"])
    finally:
        if decoy_proc is not None and decoy_proc.poll() is None:
            decoy_proc.terminate()
            try:
                decoy_proc.wait(timeout=3)
            except Exception:
                decoy_proc.kill()
        prov.cleanup(tmp_path, False)
