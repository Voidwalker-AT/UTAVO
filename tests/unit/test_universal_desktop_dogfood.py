"""Phases 10 & 11: Universal Desktop Dogfood Engine & Negative-Control Qualification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from utavo.dogfood.models import DogfoodVerdict, validate_scenario_dict
from utavo.dogfood.orchestrator import DogfoodOrchestrator, request_run_cancellation
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.service import DogfoodService
from utavo.persistence.database import Database


SYNTHETIC_APP_CODE = r"""
import json, sys, subprocess, time
from pathlib import Path
import tkinter as tk

mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
state_file = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("state.json")

root = tk.Tk()
root.title(f"UTAVO Synthetic Desktop Fixture [{mode}]")
root.geometry("760x480+80+80")
root.configure(bg="#141820")

# A. Standard controls
status_var = tk.StringVar(value="READY")
lbl = tk.Label(root, textvariable=status_var, fg="#e6edf3", bg="#141820", font=("Consolas", 12))
lbl.pack(pady=4)

def on_save():
    if mode == "fake_save":
        status_var.set("Saved")  # Fake UI success without writing state_file!
        return
    if mode == "noop":
        return
    state_file.write_text(json.dumps({"saved": True, "mode": mode}), encoding="utf-8")
    status_var.set("Saved")

btn_save = tk.Button(root, text="SaveState", command=on_save)
btn_save.pack(pady=2)
root.bind_all("<Control-s>", lambda _ev: on_save())
root.bind_all("<Control-S>", lambda _ev: on_save())

# B & C. Custom-rendered Canvas without AutomationPeer (simulates terminal/custom control)
canvas = tk.Canvas(root, width=700, height=280, bg="#10141c", highlightthickness=1, highlightbackground="#3b4252")
canvas.pack(pady=6)

lines = ["UTAVO-SYNTH-TERM> ready"]
current_line = ""
child_proc = None

def render_canvas():
    canvas.delete("all")
    y = 20
    for ln in lines[-8:]:
        canvas.create_text(16, y, anchor="w", text=ln, fill="#e6edf3", font=("Consolas", 15))
        y += 28
    canvas.create_text(16, y, anchor="w", text=f"> {current_line}_", fill="#7ee787", font=("Consolas", 15))

def on_key(ev):
    global current_line, child_proc
    if (ev.state & 0x4) and ev.keysym.lower() == "s":
        on_save()
        return "break"
    if ev.keysym == "Return":
        cmd = current_line.strip()
        lines.append(f"> {cmd}")
        current_line = ""
        if cmd.startswith("echo "):
            lines.append(cmd[5:])
        elif cmd.startswith("touch "):
            p = state_file.parent / cmd[6:].strip()
            p.write_text("SENTINEL_OK", encoding="utf-8")
            lines.append(f"WROTE {p.name}")
        elif cmd == "spawn_child":
            child_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            lines.append(f"CHILD_PID {child_proc.pid}")
        render_canvas()
    elif ev.keysym == "BackSpace":
        current_line = current_line[:-1]
        render_canvas()
    elif ev.char and ord(ev.char) >= 32:
        current_line += ev.char
        render_canvas()

def on_canvas_click(ev):
    canvas.focus_set()
    canvas.create_oval(ev.x - 6, ev.y - 6, ev.x + 6, ev.y + 6, fill="#58a6ff", outline="")

canvas.bind("<Key>", on_key)
canvas.bind("<Button-1>", on_canvas_click)
render_canvas()

if mode == "focus_steal":
    def steal():
        subprocess.Popen([sys.executable, "-c", "import tkinter as tk; r=tk.Tk(); r.title('FocusStealer'); r.geometry('300x150+500+200'); r.attributes('-topmost', True); r.after(20000, r.destroy); r.mainloop()"])
    root.after(800, steal)

def on_close():
    if child_proc is not None and child_proc.poll() is None:
        child_proc.terminate()
    root.destroy()

root.protocol("WM_DELETE_WINDOW", on_close)
root.mainloop()
"""


def _write_fixture(tmp_path: Path) -> Path:
    app = tmp_path / "synth_app.py"
    app.write_text(SYNTHETIC_APP_CODE, encoding="utf-8")
    return app


def test_schema_validation_new_desktop_actions_and_forbidden_chords():
    bad_chord = {
        "schema_version": 1,
        "id": "bad-chord",
        "name": "Bad Chord",
        "target": {"kind": "desktop_application", "product": "Demo"},
        "execution": {"provider": "desktop"},
        "steps": [{"id": "s1", "action": "send_keys", "value": "Ctrl+Alt+Delete"}],
    }
    sc, res = validate_scenario_dict(bad_chord)
    assert not res.valid and sc is None
    assert any(i.code == "forbidden_key_chord" for i in res.issues)

    bad_resize = {
        "schema_version": 1,
        "id": "bad-resize",
        "name": "Bad Resize",
        "target": {"kind": "desktop_application", "product": "Demo"},
        "execution": {"provider": "desktop"},
        "steps": [{"id": "s1", "action": "resize_window", "params": {"width": 50, "height": 50}}],
    }
    sc2, res2 = validate_scenario_dict(bad_resize)
    assert not res2.valid and sc2 is None
    assert any(i.code == "invalid_window_size" for i in res2.issues)


@pytest.mark.skipif(os.name != "nt", reason="Windows desktop UIA/OCR test")
def test_synthetic_custom_canvas_ocr_visual_diff_resize_and_child_cleanup(tmp_path: Path):
    app = _write_fixture(tmp_path)
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    state_file = tmp_path / "state.json"

    raw = {
        "schema_version": 1,
        "id": "SYNTH-CUSTOM-01",
        "name": "Synthetic Custom Canvas & Terminal Observation",
        "target": {
            "kind": "desktop_application",
            "product": "SynthApp",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "normal", str(state_file)],
            "window_title_contains": "UTAVO Synthetic Desktop Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "hybrid", "timeout_seconds": 120.0, "step_timeout_seconds": 25.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "focus", "action": "focus", "params": {"bring_to_front": True}},
            {"id": "shot_before", "action": "capture_screenshot"},
            {"id": "click_canvas", "action": "click", "params": {"rel_x": 300, "rel_y": 240, "bring_to_front": True}},
            {"id": "type_cmd", "action": "type_text", "value": "echo SYNTH-TOKEN-7741", "params": {"submit": True, "bring_to_front": True}},
            {"id": "type_touch", "action": "type_text", "value": "touch sentinel_ok.txt", "params": {"submit": True, "bring_to_front": True}},
            {"id": "sleep1", "action": "sleep", "params": {"seconds": 0.4}},
            {"id": "shot_after", "action": "capture_screenshot", "params": {"compare_to_step": "shot_before"}},
            {"id": "ocr_obs", "action": "observe_text"},
            {"id": "resize", "action": "resize_window", "params": {"width": 900, "height": 560}},
            {"id": "save_btn", "action": "send_keys", "params": {"keys": "Ctrl+s", "bring_to_front": True}},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_shot", "type": "screenshot_valid", "target": "shot_after"},
            {"id": "a_diff", "type": "visual_changed", "params": {"before_step": "shot_before", "after_step": "shot_after"}},
            {"id": "a_ocr", "type": "ocr_text_contains", "target": "ocr_obs", "expected": "SYNTH-TOKEN-7741"},
            {"id": "a_bounds", "type": "window_bounds_changed", "target": "resize"},
            {"id": "a_sentinel", "type": "file_exists", "target": str(tmp_path / "sentinel_ok.txt")},
            {"id": "a_state", "type": "json_field_equals", "target": str(state_file), "params": {"field": "saved"}, "expected": True},
            {"id": "a_clean", "type": "no_residual_owned_session"},
        ],
    }
    svc.register_scenario(raw)
    svc.approve_scenario("SYNTH-CUSTOM-01", approved_by="pytest")
    run = svc.run_scenario("SYNTH-CUSTOM-01")
    assert run.verdict == DogfoodVerdict.PASSED, f"errors={run.errors}, assertions={[(a.assertion_id, a.verdict, a.message) for a in run.assertion_results]}"
    assert all(sr.capability is not None for sr in run.step_results if sr.verdict == DogfoodVerdict.PASSED)


@pytest.mark.skipif(os.name != "nt", reason="Windows desktop UIA/OCR test")
def test_negative_controls_fake_save_and_focus_steal(tmp_path: Path):
    app = _write_fixture(tmp_path)
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    fake_state = tmp_path / "fake_state.json"

    # 1. Fake save: UI says Saved, but file is not written -> MUST FAIL!
    raw_fake = {
        "schema_version": 1,
        "id": "SYNTH-FAKE-SAVE",
        "name": "Fake Save Negative Control",
        "target": {
            "kind": "desktop_application",
            "product": "SynthApp",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "fake_save", str(fake_state)],
            "window_title_contains": "UTAVO Synthetic Desktop Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 90.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "focus", "action": "focus"},
            {"id": "save_btn", "action": "send_keys", "params": {"keys": "Ctrl+s", "bring_to_front": True}},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_file", "type": "file_exists", "target": str(fake_state)},
        ],
    }
    svc.register_scenario(raw_fake)
    svc.approve_scenario("SYNTH-FAKE-SAVE", approved_by="pytest")
    run_fake = svc.run_scenario("SYNTH-FAKE-SAVE")
    assert run_fake.verdict == DogfoodVerdict.FAILED

    # 2. Focus steal: external topmost window steals focus -> type_text without bring_to_front MUST BLOCK!
    raw_steal = {
        "schema_version": 1,
        "id": "SYNTH-FOCUS-STEAL",
        "name": "Focus Steal Negative Control",
        "target": {
            "kind": "desktop_application",
            "product": "SynthApp",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "focus_steal", str(fake_state)],
            "window_title_contains": "UTAVO Synthetic Desktop Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 90.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "wait_steal", "action": "sleep", "params": {"seconds": 1.6}},
            {"id": "type_blocked", "action": "type_text", "value": "SHOULD_NOT_TYPE", "params": {"bring_to_front": False}},
        ],
        "assertions": [
            {"id": "a_clean", "type": "no_residual_owned_session"},
        ],
    }
    svc.register_scenario(raw_steal)
    svc.approve_scenario("SYNTH-FOCUS-STEAL", approved_by="pytest")
    run_steal = svc.run_scenario("SYNTH-FOCUS-STEAL")
    assert run_steal.verdict == DogfoodVerdict.BLOCKED


@pytest.mark.skipif(os.name != "nt", reason="Windows desktop UIA/OCR test")
def test_negative_control_noop_visual_and_child_process_cleanup(tmp_path: Path):
    app = _write_fixture(tmp_path)
    state_file = tmp_path / "noop_state.json"
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)

    raw_noop = {
        "schema_version": 1,
        "id": "SYNTH-NOOP-VISUAL",
        "name": "No-op Visual Unchanged Negative Control",
        "target": {
            "kind": "desktop_application",
            "product": "SynthApp",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "noop", str(state_file)],
            "window_title_contains": "UTAVO Synthetic Desktop Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "hybrid", "timeout_seconds": 90.0, "step_timeout_seconds": 10.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "focus", "action": "focus", "params": {"bring_to_front": True}},
            {"id": "shot_before", "action": "capture_screenshot"},
            {"id": "sleep1", "action": "sleep", "params": {"seconds": 0.2}},
            {"id": "shot_after", "action": "capture_screenshot", "params": {"compare_to_step": "shot_before"}},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_diff", "type": "visual_changed", "params": {"before_step": "shot_before", "after_step": "shot_after", "min_changed_fraction": 0.005}},
        ],
    }
    svc.register_scenario(raw_noop)
    svc.approve_scenario("SYNTH-NOOP-VISUAL", approved_by="pytest")
    run_noop = svc.run_scenario("SYNTH-NOOP-VISUAL")
    assert run_noop.verdict == DogfoodVerdict.FAILED
    assert any(a.assertion_id == "a_diff" and a.verdict == DogfoodVerdict.FAILED for a in run_noop.assertion_results)


def test_phase13b_json_path_strictness_and_temp_ps1_cleanup(tmp_path: Path):
    from utavo.dogfood.assertions import _MISSING, _json_path_get
    from utavo.dogfood.models import DogfoodAssertion, StepResult
    from utavo.dogfood.assertions import evaluate_assertion

    # 1. Valid dot and bracket access
    sample = {"controls": [{"name": "Tab2"}, {"name": "Tab3"}], "dict_zero": {"0": "wrong"}, "null_val": None}
    assert _json_path_get(sample, "controls[0].name") == "Tab2"
    assert _json_path_get(sample, "controls[1].name") == "Tab3"
    # 2. Bracket index must not resolve dict key "0"
    assert _json_path_get(sample, "dict_zero[0]") is _MISSING
    # 3. Out-of-range, negative, and malformed expressions return _MISSING
    assert _json_path_get(sample, "controls[9].name") is _MISSING
    assert _json_path_get(sample, "controls[-1].name") is _MISSING
    assert _json_path_get(sample, "controls[abc].name") is _MISSING
    assert _json_path_get(sample, "missing.path") is _MISSING
    # 4. Present null value vs missing key
    assert _json_path_get(sample, "null_val") is None
    # 5. Missing path must NOT satisfy expected=None in json_field_equals
    f = tmp_path / "data.json"
    f.write_text(json.dumps(sample), encoding="utf-8")
    ar = evaluate_assertion(
        DogfoodAssertion(id="a_miss", type="json_field_equals", target=str(f), params={"field": "no_such_key"}, expected=None),
        step_results=[],
        provider=None,
        variables={},
        before_snapshots={},
        scenario=None,
        disposable_dir=tmp_path,
    )
    assert ar.verdict == DogfoodVerdict.FAILED
    assert "missing" in ar.message.lower()

    # 6. Verify visual_obs.py does not use permissive strict=False
    v_src = (Path(__file__).resolve().parents[2] / "src/utavo/dogfood/visual_obs.py").read_text(encoding="utf-8")
    assert "strict=False" not in v_src
