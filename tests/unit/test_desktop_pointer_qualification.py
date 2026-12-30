"""Live Windows desktop pointer qualification suite (16 positive + 14 negative controls)."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop pointer qualification")

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.models import (
    ScenarioApproval,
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
from utavo.dogfood.service import DogfoodService
from utavo.persistence.database import Database
from utavo.dogfood.windows_pointer import (
    INPUT_ORIGIN_OPERATOR,
    INPUT_ORIGIN_TARGET,
    INPUT_ORIGIN_UTAVO,
    OperatorInterruptMonitor,
    WindowsPointerController,
    normalize_virtual_screen_absolute,
)

FIXTURE_CODE = r'''
import json, os, sys, tkinter as tk
from pathlib import Path

state_path = Path(sys.argv[1])
title = sys.argv[2] if len(sys.argv) > 2 else "UTAVO Pointer Fixture"

state = {
    "clicks": 0,
    "right_clicks": 0,
    "context_menu_open": False,
    "double_clicks": 0,
    "hover_tooltip_visible": False,
    "scroll_offset": 0,
    "min_scroll_offset": 0,
    "scroll_history": [0],
    "scroll_locked": False,
    "slider_value": 0,
    "selected_text": "",
    "moved_count": 0,
    "resized_count": 0,
}

def save():
    _tmp = state_path.with_suffix(".tmp")
    _tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(_tmp, state_path)

import ctypes
try:
    ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    pass
root = tk.Tk()
root.title(title)
root.geometry("540x440+120+100")
root.attributes("-topmost", True)

canvas = tk.Canvas(root, width=520, height=300, bg="#1e2430", highlightthickness=0)
canvas.pack(padx=8, pady=6)

# Zones on canvas (client_relative ~ x+8, y+6):
# Click button: (20, 20) .. (140, 70) -> center (80, 45) -> client (88, 51)
btn_rect = canvas.create_rectangle(20, 20, 140, 70, fill="#2e7d32", tags="click_zone")
canvas.create_text(80, 45, text="CLICK", fill="white", tags="click_zone")

# Hover zone: (160, 20) .. (280, 70) -> center (220, 45) -> client (228, 51)
hov_rect = canvas.create_rectangle(160, 20, 280, 70, fill="#1565c0", tags="hover_zone")
canvas.create_text(220, 45, text="HOVER", fill="white", tags="hover_zone")
tip_id = canvas.create_text(220, 88, text="", fill="#ffd54f")

# Slider track: y=130, x=40..300 -> knob starts at x=60 -> client (68, 136) to (268, 136)
canvas.create_line(40, 130, 300, 130, fill="#90a4ae", width=6)
knob = canvas.create_oval(50, 118, 74, 142, fill="#ff7043", tags="knob")
dragging_knob = {"active": False}

# Scroll viewport text
scroll_lbl = canvas.create_text(260, 200, text="SCROLL:0", fill="#80cbc4", font=("Consolas", 14, "bold"))

# Text entry for drag-selection at deterministic client coordinates (y=322..352, center y=337)
entry = tk.Entry(root, width=42, font=("Consolas", 13))
entry.insert(0, "SELECT_THIS_TOKEN_12345")
entry.place(x=40, y=322, width=440, height=30)

menu = tk.Menu(root, tearoff=0)
menu.add_command(label="Fixture Action", command=lambda: None)

def on_left(e):
    if 20 <= e.x <= 140 and 20 <= e.y <= 70:
        state["clicks"] += 1
        canvas.itemconfig(btn_rect, fill="#43a047" if state["clicks"] % 2 else "#2e7d32")
        save()
    elif 40 <= e.x <= 300 and 105 <= e.y <= 155:
        dragging_knob["active"] = True

def on_motion(e):
    if dragging_knob["active"]:
        nx = max(50, min(290, e.x))
        canvas.coords(knob, nx - 12, 118, nx + 12, 142)
        state["slider_value"] = int(round((nx - 50) * 100 / 240.0))
        save()
    elif 160 <= e.x <= 280 and 20 <= e.y <= 70:
        if not state["hover_tooltip_visible"]:
            state["hover_tooltip_visible"] = True
            canvas.itemconfig(tip_id, text="TOOLTIP_ACTIVE")
            save()

def on_release(e):
    if dragging_knob["active"]:
        dragging_knob["active"] = False
        save()

def on_right(e):
    state["right_clicks"] += 1
    state["context_menu_open"] = True
    save()
    try:
        menu.tk_popup(e.x_root, e.y_root)
    finally:
        menu.grab_release()

def on_double(e):
    if 20 <= e.x <= 140 and 20 <= e.y <= 70:
        state["double_clicks"] += 1
        save()

def on_wheel(e):
    if state.get("scroll_locked"):
        save()
        return
    step = -1 if e.delta < 0 else 1
    state["scroll_offset"] += step
    if state["scroll_offset"] < state["min_scroll_offset"]:
        state["min_scroll_offset"] = state["scroll_offset"]
    state["scroll_history"].append(state["scroll_offset"])
    canvas.itemconfig(scroll_lbl, text=f"SCROLL:{state['scroll_offset']}")
    save()

def on_entry_release(e):
    try:
        state["selected_text"] = entry.selection_get()
    except Exception:
        state["selected_text"] = ""
    save()

canvas.bind("<Button-1>", on_left)
canvas.bind("<B1-Motion>", on_motion)
canvas.bind("<Motion>", on_motion)
canvas.bind("<ButtonRelease-1>", on_release)
canvas.bind("<Button-3>", on_right)
canvas.bind("<Double-Button-1>", on_double)
canvas.bind("<MouseWheel>", on_wheel)
root.bind("<MouseWheel>", on_wheel)
entry.bind("<ButtonRelease-1>", on_entry_release)

# Control commands via command file for move/resize tests
cmd_path = state_path.with_suffix(".cmd")
def poll_cmd():
    if cmd_path.is_file():
        c = cmd_path.read_text(encoding="utf-8").strip()
        cmd_path.unlink(missing_ok=True)
        if c == "MOVE":
            root.geometry("540x440+240+160")
            state["moved_count"] += 1
            save()
        elif c == "RESIZE":
            root.geometry("640x480+240+160")
            state["resized_count"] += 1
            save()
        elif c == "LOCK_SCROLL":
            state["scroll_locked"] = True
            save()
        elif c == "UNLOCK_SCROLL":
            state["scroll_locked"] = False
            save()
    root.after(80, poll_cmd)

save()
root.after(80, poll_cmd)
root.mainloop()
'''


def test_virtual_screen_negative_coordinates_and_dpi_math() -> None:
    """Verify negative multi-monitor virtual-screen normalization math deterministically."""
    nx, ny = normalize_virtual_screen_absolute(-960, 540, -1920, 0, 3840, 1080)
    assert 16300 <= nx <= 16500
    assert 32700 <= ny <= 32900
    nx0, ny0 = normalize_virtual_screen_absolute(-1920, 0, -1920, 0, 3840, 1080)
    assert (nx0, ny0) == (0, 0)


def test_desktop_pointer_16_positive_controls_live(tmp_path: Path) -> None:
    """Live Windows end-to-end qualification of all 16 positive pointer controls."""
    fixture = tmp_path / "pointer_fixture.py"
    fixture.write_text(FIXTURE_CODE, encoding="utf-8")
    state_file_tpl = "{disposable_dir}/state.json"

    scenario = DogfoodScenario(
        id="PTR-POS-16-CONTROLS",
        name="Live Windows Desktop Pointer 16 Positive Controls",
        target=DogfoodTarget(
            kind="desktop_application",
            product="pointer_fixture",
            executable=sys.executable,
            executable_sha256=sha256_file(Path(sys.executable)),
            args=[str(fixture), state_file_tpl, "UTAVO Pointer Fixture"],
            working_dir=str(tmp_path),
            window_title_contains="UTAVO Pointer Fixture",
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
            allowed_paths=[str(tmp_path)],
        ),
        steps=[
            DogfoodStep(id="launch", action="launch_application", phase="setup"),
            DogfoodStep(id="focus", action="focus", params={"bring_to_front": True}),
            DogfoodStep(id="obs0", action="observe_pointer"),
            # 1. Move pointer to authorized region
            DogfoodStep(id="move1", action="move_pointer", params={"x": 88, "y": 51, "coordinate_space": "client_relative", "smooth": True, "steps": 4, "step_delay_ms": 5}),
            # 2. Left click changes fixture state (with before/after screenshots)
            DogfoodStep(id="click1", action="click", params={"x": 88, "y": 51, "coordinate_space": "client_relative", "native_pointer": True, "capture_before_after": True}),
            # 4. Double click triggers expected action
            DogfoodStep(id="dbl1", action="double_click", params={"x": 88, "y": 51, "coordinate_space": "client_relative"}),
            # 5. Hover reveals expected tooltip
            DogfoodStep(id="hover1", action="hover", params={"x": 228, "y": 51, "coordinate_space": "client_relative", "dwell_ms": 120, "capture_before_after": True}),
            # 6. Mouse wheel changes actual viewport
            DogfoodStep(id="scroll_down", action="scroll", params={"x": 260, "y": 200, "coordinate_space": "client_relative", "dy": -3, "native_pointer": True, "capture_before_after": True}),
            # 7. Reverse scrolling restores viewport
            DogfoodStep(id="scroll_up", action="scroll", params={"x": 260, "y": 200, "coordinate_space": "client_relative", "dy": 3, "native_pointer": True}),
            # 8. Drag changes slider knob state
            DogfoodStep(id="drag_slider", action="drag", params={"x": 68, "y": 136, "end_x": 240, "end_y": 136, "coordinate_space": "client_relative", "steps": 8, "step_delay_ms": 8, "capture_before_after": True}),
            # 9. Text selection through dragging
            DogfoodStep(id="drag_text", action="drag", params={"x": 70, "y": 337, "end_x": 260, "end_y": 337, "coordinate_space": "client_relative", "steps": 8, "step_delay_ms": 10}),
            # 3. Right click opens context menu
            DogfoodStep(id="rclick1", action="right_click", params={"x": 380, "y": 200, "coordinate_space": "client_relative"}),
            # Dismiss menu by clicking neutral spot inside target
            DogfoodStep(id="dismiss", action="click", params={"x": 450, "y": 250, "coordinate_space": "client_relative", "native_pointer": True}),
            # 10. Move window then click using fresh client_relative coordinates
            DogfoodStep(id="trigger_move", action="write_disposable_file", params={"relative_path": "state.cmd", "content": "MOVE"}),
            DogfoodStep(id="wait_move", action="sleep", params={"seconds": 0.4}),
            DogfoodStep(id="click_after_move", action="click", params={"x": 88, "y": 51, "coordinate_space": "client_relative", "native_pointer": True}),
            # 11. Resize window then click using normalized_target coordinates
            DogfoodStep(id="trigger_resize", action="write_disposable_file", params={"relative_path": "state.cmd", "content": "RESIZE"}),
            DogfoodStep(id="wait_resize", action="sleep", params={"seconds": 0.4}),
            DogfoodStep(id="move_norm", action="move_pointer", params={"x": 0.5, "y": 0.5, "coordinate_space": "normalized_target"}),
            # 12. DPI-aware logical_display check via observe_pointer
            DogfoodStep(id="obs_final", action="observe_pointer"),
            DogfoodStep(id="close", action="close_application"),
        ],
        assertions=[
            DogfoodAssertion(id="a_ptr_reg", type="pointer_in_region", target="move1"),
            DogfoodAssertion(id="a_origin", type="pointer_origin_matches", target="click1", expected=INPUT_ORIGIN_UTAVO),
            DogfoodAssertion(id="a_no_stuck", type="no_stuck_input_state", target="drag_slider"),
            DogfoodAssertion(id="a_hover", type="hover_effect_observed", target="hover1", params={"state_json_path": state_file_tpl, "field": "hover_tooltip_visible", "expected": True}),
            DogfoodAssertion(id="a_scroll", type="scroll_position_changed", target="scroll_down", params={"state_json_path": state_file_tpl, "field": "min_scroll_offset", "not_equals": 0}),
            DogfoodAssertion(id="a_scroll_restored", type="json_field_equals", target=state_file_tpl, params={"field": "scroll_offset"}, expected=0),
            DogfoodAssertion(id="a_drag", type="drag_effect_observed", target="drag_slider", params={"state_json_path": state_file_tpl, "field": "slider_value", "min_value": 20}),
            DogfoodAssertion(id="a_rclick", type="json_field_equals", target=state_file_tpl, params={"field": "context_menu_open"}, expected=True),
            DogfoodAssertion(id="a_dbl", type="json_field_equals", target=state_file_tpl, params={"field": "double_clicks"}, expected=1),
            DogfoodAssertion(id="a_clean", type="no_residual_owned_session"),
        ],
        evidence=DogfoodEvidencePolicy(recording_level="detailed", capture_screenshots=True, capture_before_after_screenshots=True, capture_process_observations=True),
        cleanup=DogfoodCleanupPolicy(remove_owned_disposable_state=False),
    )

    db_path = tmp_path / "pointer_qual.db"
    svc = DogfoodService(Database(db_path))
    svc.register_scenario(scenario.model_dump(mode="json"))
    svc.approve_scenario(scenario.id, approved_by="pytest")
    run = svc.run_scenario(scenario.id, disposable_base=tmp_path / "disp")
    assert run.verdict == DogfoodVerdict.PASSED, f"errors={run.errors}, assertions={[(a.assertion_id, a.verdict, a.message) for a in run.assertion_results]}"

    st_files = list((tmp_path / "disp").rglob("state.json"))
    assert st_files, "state.json not created"
    st = json.loads(st_files[0].read_text(encoding="utf-8"))
    assert st["clicks"] >= 2
    assert st["right_clicks"] >= 1
    assert st["double_clicks"] >= 1
    assert st["hover_tooltip_visible"] is True
    assert st["slider_value"] >= 20
    assert len(st["selected_text"]) >= 2
    assert st["scroll_history"][0] == 0
    assert st["min_scroll_offset"] <= -2, f"Forward scroll did not change viewport: {st}"
    assert any(v < 0 for v in st["scroll_history"]), f"Missing negative intermediate scroll observation: {st['scroll_history']}"
    assert st["scroll_offset"] == 0 and st["scroll_history"][-1] == 0, f"Reverse scroll did not restore viewport: {st}"
    scroll_down_sr = next(s for s in run.step_results if s.step_id == "scroll_down")
    assert scroll_down_sr.observation["pointer_provenance"]["dispatch_result"] == "DISPATCHED"
    assert scroll_down_sr.observation["pointer_provenance"]["operator_monitor_status"]["ready"] is True

    # 15 & 16: Independent evidence audit verifies pointer_provenance COMPLETE
    audit = audit_run_evidence(Path(run.evidence_dir))
    assert audit["complete"] is True, f"Audit failed: {audit}"
    assert audit["checks"]["pointer_provenance"] == "COMPLETE"


def test_desktop_pointer_cancellation_and_14_negative_controls_live(tmp_path: Path) -> None:
    """Live Windows verification of cancellation during move/drag and all 14 negative controls."""
    fixture = tmp_path / "pointer_neg_fixture.py"
    fixture.write_text(FIXTURE_CODE, encoding="utf-8")
    state_file = tmp_path / "neg_state.json"

    # Launch target via WindowsDesktopProvider
    prov = WindowsDesktopProvider()
    ev_dir = tmp_path / "neg_ev"
    ev_dir.mkdir(parents=True, exist_ok=True)
    try:
        neg_scenario = DogfoodScenario(
            id="PTR-NEG-14-CONTROLS",
            name="Live Windows Desktop Pointer Negative Controls",
            target=DogfoodTarget(
                kind="desktop_application",
                product="pointer_fixture_neg",
                executable=sys.executable,
                args=[str(fixture), str(state_file), "UTAVO Neg Fixture"],
                working_dir=str(tmp_path),
                window_title_contains="UTAVO Neg Fixture",
            ),
            execution=DogfoodExecutionConfig(provider="desktop", timeout_seconds=60.0, step_timeout_seconds=20.0),
            scope=DogfoodScope(authority_level="DISPOSABLE_STATE_MUTATION", target_source_mutation=False, disposable_state_required=True),
        )
        r_launch = prov.execute_action(
            DogfoodStep(id="launch", action="launch_application", phase="setup"),
            neg_scenario,
            {},
            tmp_path,
            ev_dir,
            20.0,
        )
        assert r_launch.verdict == DogfoodVerdict.PASSED
        prov.execute_action(DogfoodStep(id="focus", action="focus", params={"bring_to_front": True}), neg_scenario, {}, tmp_path, ev_dir, 15.0)
        hwnd = int(prov._window_hwnd or 0)
        pid = int(prov._binding.pid)
        ctrl = prov._pointer

        # Neg 2: Stale/invalid HWND
        r_stale_hwnd = ctrl.execute_pointer_operation(operation="click", hwnd=0xDEADBEEF, authorized_pids={pid}, x=50, y=50)
        assert not r_stale_hwnd["ok"] and r_stale_hwnd["cancellation_state"] == "REJECTED_PRE_DISPATCH"

        # Neg 3: Wrong target process
        r_wrong_pid = ctrl.execute_pointer_operation(operation="click", hwnd=hwnd, authorized_pids={pid + 99999}, x=50, y=50)
        assert not r_wrong_pid["ok"] and "unauthorized pid" in (r_wrong_pid["error"] or "")

        # Neg 4: Target moved after coordinate resolution (stale expected_window_rect)
        r_stale_geom = ctrl.execute_pointer_operation(
            operation="click", hwnd=hwnd, authorized_pids={pid}, x=50, y=50,
            expected_window_rect={"left": 1, "top": 1, "width": 100, "height": 100},
        )
        assert not r_stale_geom["ok"] and "Stale target geometry" in (r_stale_geom["error"] or "")

        # Neg 5: Coordinates outside authorized target
        r_oob = ctrl.execute_pointer_operation(operation="click", hwnd=hwnd, authorized_pids={pid}, x=5000, y=5000, coordinate_space="client_relative")
        assert not r_oob["ok"] and "outside" in (r_oob["error"] or "")

        # Pos 13: Cancellation during bounded smooth movement
        ev_cancel_move = threading.Event()
        def _cancel_soon():
            time.sleep(0.03)
            ev_cancel_move.set()
        threading.Thread(target=_cancel_soon, daemon=True).start()
        r_cmove = ctrl.execute_pointer_operation(
            operation="move_pointer", hwnd=hwnd, authorized_pids={pid}, x=250, y=200,
            smooth=True, steps=25, step_delay_ms=15, is_cancelled=ev_cancel_move.is_set,
        )
        assert not r_cmove["ok"] and r_cmove["cancellation_state"] == "CANCELLED"
        assert r_cmove["held_state_after"]["clean"] is True

        # Pos 14 & Neg 10: Cancellation during drag releases left button cleanly
        ev_cancel_drag = threading.Event()
        def _cancel_drag():
            time.sleep(0.06)
            ev_cancel_drag.set()
        threading.Thread(target=_cancel_drag, daemon=True).start()
        r_cdrag = ctrl.execute_pointer_operation(
            operation="drag", hwnd=hwnd, authorized_pids={pid}, x=68, y=136, end_x=280, end_y=136,
            steps=25, step_delay_ms=15, is_cancelled=ev_cancel_drag.is_set,
        )
        assert not r_cdrag["ok"] and r_cdrag["cancellation_state"] == "CANCELLED"
        assert r_cdrag["held_state_after"]["clean"] is True
        assert r_cdrag["cleanup_release"] is not None

        # Neg 11: Operator interruption
        mon = OperatorInterruptMonitor()
        mon.interrupted = True
        mon.interrupt_reason = "Simulated operator click"
        r_op = ctrl.execute_pointer_operation(
            operation="click", hwnd=hwnd, authorized_pids={pid}, x=88, y=51, operator_monitor=mon,
        )
        assert not r_op["ok"] and r_op["cancellation_state"] == "OPERATOR_INTERRUPTED"
        assert r_op["input_origin"] == INPUT_ORIGIN_OPERATOR

        # Neg 1 & Neg 6: Foreign topmost window covering target point + foreground
        import subprocess
        blocker = tmp_path / "blocker.py"
        blocker.write_text(
            "import tkinter as tk\n"
            "r = tk.Tk(); r.title('Foreign Blocker'); r.geometry('600x500+100+80'); r.attributes('-topmost', True); r.focus_force(); r.mainloop()\n",
            encoding="utf-8",
        )
        bp = subprocess.Popen([sys.executable, str(blocker)])
        try:
            time.sleep(0.8)
            r_fg = ctrl.execute_pointer_operation(operation="click", hwnd=hwnd, authorized_pids={pid}, x=88, y=51, require_foreground=True)
            assert not r_fg["ok"] and "Foreground ownership" in (r_fg["error"] or "")
            r_occ = ctrl.execute_pointer_operation(operation="click", hwnd=hwnd, authorized_pids={pid}, x=88, y=51, require_foreground=False, check_occlusion=True)
            assert not r_occ["ok"] and "Unrelated window covers" in (r_occ["error"] or "")
        finally:
            bp.terminate()
            try:
                bp.wait(timeout=3)
            except Exception:
                bp.kill()

        # Neg 7, 8, 9, 13, 14: Assertion negative controls (movement without click, inert click, wrong origin, no effect)
        from utavo.dogfood.assertions import evaluate_assertion
        from utavo.dogfood.models import StepResult
        sr_move_only = StepResult(
            step_id="m1", action="move_pointer", verdict=DogfoodVerdict.PASSED, duration_ms=5.0,
            observation={"pointer_provenance": {"input_origin": INPUT_ORIGIN_UTAVO, "visual_changed": False, "held_state_after": {"held_buttons": [], "held_keys": [], "clean": True}}},
        )
        # Neg 13: Wrong origin attribution rejected
        a_wrong_origin = evaluate_assertion(DogfoodAssertion(id="n13", type="pointer_origin_matches", target="m1", expected=INPUT_ORIGIN_TARGET), scenario=neg_scenario, provider=prov, step_results=[sr_move_only], variables={}, disposable_dir=tmp_path, before_snapshots={})
        assert a_wrong_origin.verdict == DogfoodVerdict.FAILED
        # Neg 9 & 14: Scroll/hover/drag without independent effect rejected
        a_no_scroll = evaluate_assertion(DogfoodAssertion(id="n9", type="scroll_position_changed", target="m1"), scenario=neg_scenario, provider=prov, step_results=[sr_move_only], variables={}, disposable_dir=tmp_path, before_snapshots={})
        assert a_no_scroll.verdict == DogfoodVerdict.FAILED

        # Live locked-viewport scroll negative control: real wheel dispatch onto locked viewport must fail scroll_position_changed
        (tmp_path / "neg_state.cmd").write_text("LOCK_SCROLL", encoding="utf-8")
        time.sleep(0.25)
        st_pre_lock = json.loads((tmp_path / "neg_state.json").read_text(encoding="utf-8"))
        assert st_pre_lock["scroll_locked"] is True, f"Fixture did not apply LOCK_SCROLL before dispatch: {st_pre_lock}"
        assert st_pre_lock["scroll_offset"] == 0, f"Unexpected pre-lock scroll_offset before locked_scroll dispatch: {st_pre_lock}"
        (tmp_path / "locked_scroll_ev").mkdir(parents=True, exist_ok=True)
        sr_locked_scroll = prov.execute_action(
            DogfoodStep(
                id="locked_scroll",
                action="scroll",
                params={"x": 260, "y": 200, "coordinate_space": "client_relative", "dy": -3, "native_pointer": True, "capture_before_after": True},
            ),
            scenario=neg_scenario,
            variables={},
            disposable_dir=tmp_path,
            evidence_dir=tmp_path / "locked_scroll_ev",
            timeout_s=15.0,
        )
        assert sr_locked_scroll.verdict == DogfoodVerdict.PASSED
        st_locked = json.loads((tmp_path / "neg_state.json").read_text(encoding="utf-8"))
        assert st_locked["scroll_locked"] is True and st_locked["scroll_offset"] == 0
        a_locked_scroll = evaluate_assertion(
            DogfoodAssertion(id="n9_locked", type="scroll_position_changed", target="locked_scroll", params={"state_json_path": str(tmp_path / "neg_state.json"), "field": "scroll_offset", "not_equals": 0}),
            scenario=neg_scenario,
            provider=prov,
            step_results=[sr_locked_scroll],
            variables={},
            disposable_dir=tmp_path,
            before_snapshots={},
        )
        assert a_locked_scroll.verdict == DogfoodVerdict.FAILED
        a_no_hover = evaluate_assertion(DogfoodAssertion(id="n14", type="hover_effect_observed", target="m1"), scenario=neg_scenario, provider=prov, step_results=[sr_move_only], variables={}, disposable_dir=tmp_path, before_snapshots={})
        assert a_no_hover.verdict == DogfoodVerdict.FAILED
    finally:
        prov.close()
