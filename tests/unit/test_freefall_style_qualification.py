"""Live Windows synthetic Freefall-style multi-window, overlay, async state & negative-control qualification tests."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from utavo.dogfood.models import DogfoodVerdict
from utavo.dogfood.safety import sha256_file
from utavo.dogfood.service import DogfoodService
from utavo.persistence.database import Database


SYNTH_OVERLAY_APP = r'''import ctypes
import json
import os
import sys
import tkinter as tk
from pathlib import Path

mode = sys.argv[1]  # "good" | "steal_focus" | "silent_mutate" | "no_overlay"
state_path = Path(sys.argv[2])
watch_dir = Path(sys.argv[3])

GWL_EXSTYLE = -20
WS_EX_NOACTIVATE = 0x08000000
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080

root = tk.Tk()
root.title("UTAVO Desktop Interaction Fixture")
root.geometry("560x360+100+100")

lbl = tk.Label(root, text="UTAVO Desktop Interaction Fixture Ready", font=("Segoe UI", 13))
lbl.pack(pady=16)

state = {"phase": "booting", "overlay_open": False, "killed": False, "esc_count": 0}
state_path.write_text(json.dumps(state), encoding="utf-8")

overlay = None

def _save():
    state_path.write_text(json.dumps(state), encoding="utf-8")

def _open_overlay():
    global overlay
    if mode == "no_overlay":
        state["phase"] = "ready"
        _save()
        return
    overlay = tk.Toplevel(root)
    overlay.title("UTAVO Guide Overlay")
    overlay.geometry("280x110+700+120")
    overlay.attributes("-topmost", True)
    tk.Label(overlay, text="Guide HUD: Dry-Run Active", font=("Segoe UI", 11)).pack(pady=16)
    overlay.update_idletasks()
    if mode != "steal_focus" and os.name == "nt":
        hwnd = ctypes.windll.user32.GetParent(overlay.winfo_id()) or overlay.winfo_id()
        ex = ctypes.windll.user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        ctypes.windll.user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW)
        root.focus_force()
    elif mode == "steal_focus":
        overlay.focus_force()
    if mode == "silent_mutate":
        (watch_dir / "unexpected_mutation.txt").write_text("MUTATED_IN_DRY_RUN", encoding="utf-8")
    state["overlay_open"] = True
    state["phase"] = "ready"
    _save()

def _on_escape(_ev=None):
    state["esc_count"] += 1
    if state["esc_count"] >= 2:
        state["killed"] = True
        if overlay is not None:
            try:
                overlay.destroy()
            except Exception:
                pass
        state["overlay_open"] = False
        _save()

root.bind("<Escape>", _on_escape)
root.after(350, _open_overlay)
root.after(120000, root.destroy)
root.mainloop()
'''


def _write_app(tmp_path: Path) -> Path:
    p = tmp_path / "desktop_interaction_fixture.py"
    p.write_text(SYNTH_OVERLAY_APP, encoding="utf-8")
    return p


@pytest.mark.skipif(os.name != "nt", reason="Windows desktop overlay/topology test")
def test_freefall_style_non_activating_overlay_async_state_dry_run_and_killswitch(tmp_path: Path) -> None:
    app = _write_app(tmp_path)
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    (watch_dir / "baseline.txt").write_text("immutable", encoding="utf-8")
    state_file = tmp_path / "state.json"

    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)
    raw = {
        "schema_version": 1,
        "id": "FF-STYLE-GOOD-01",
        "name": "Desktop Non-Activating Overlay, Async State, Dry-Run & Kill-Switch",
        "target": {
            "kind": "desktop_application",
            "product": "DesktopInteractionFixture",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "good", str(state_file), str(watch_dir)],
            "window_title_contains": "UTAVO Desktop Interaction Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 120.0, "step_timeout_seconds": 25.0},
        "scope": {
            "authority_level": "DISPOSABLE_STATE_MUTATION",
            "disposable_state_required": True,
            "network": "disabled",
            "allowed_paths": [str(watch_dir)],
        },
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "wait_ready", "action": "wait_for_state", "params": {"json_path": str(state_file), "field": "phase", "expected": "ready"}},
            {"id": "focus_main", "action": "focus", "params": {"bring_to_front": True}},
            {"id": "obs_win", "action": "observe_windows"},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_overlay", "type": "overlay_window_present", "target": "obs_win", "params": {"title_contains": "UTAVO Guide Overlay", "require_noactivate": True, "require_topmost": True}},
            {"id": "a_focus", "type": "focus_preserved", "target": "obs_win", "params": {"expected_foreground_title_contains": "UTAVO Desktop Interaction Fixture", "forbid_foreground_title_contains": "UTAVO Guide Overlay"}},
            {"id": "a_topo", "type": "window_topology_matches", "target": "obs_win", "params": {"min_target_windows": 2, "require_dpi_positive": True, "forbid_foreign_foreground": True}},
            {"id": "a_dryrun", "type": "directory_unchanged", "target": str(watch_dir)},
            {"id": "a_clean", "type": "no_residual_owned_session"},
        ],
    }
    svc.register_scenario(raw)
    svc.approve_scenario("FF-STYLE-GOOD-01", approved_by="pytest")
    run = svc.run_scenario("FF-STYLE-GOOD-01")
    assert run.verdict == DogfoodVerdict.PASSED, f"errors={run.errors}, assertions={[(a.assertion_id, a.verdict, a.message) for a in run.assertion_results]}"


@pytest.mark.skipif(os.name != "nt", reason="Windows desktop overlay/topology negative controls")
def test_freefall_style_negative_controls_focus_steal_silent_mutation_and_missing_overlay(tmp_path: Path) -> None:
    app = _write_app(tmp_path)
    db = Database(tmp_path / "utavo.db")
    svc = DogfoodService(db)

    # Negative Control 1: Overlay steals focus -> focus_preserved MUST FAIL
    w1 = tmp_path / "w1"
    w1.mkdir()
    s1 = tmp_path / "s1.json"
    raw_steal = {
        "schema_version": 1,
        "id": "FF-NEG-FOCUS-STEAL",
        "name": "Negative Control: Focus-Stealing Overlay",
        "target": {
            "kind": "desktop_application",
            "product": "DesktopInteractionFixture",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "steal_focus", str(s1), str(w1)],
            "window_title_contains": "UTAVO Desktop Interaction Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 90.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "wait_ready", "action": "wait_for_state", "params": {"json_path": str(s1), "field": "phase", "expected": "ready"}},
            {"id": "obs_win", "action": "observe_windows"},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_focus", "type": "focus_preserved", "target": "obs_win", "params": {"forbid_foreground_title_contains": "UTAVO Guide Overlay"}},
        ],
    }
    svc.register_scenario(raw_steal)
    svc.approve_scenario("FF-NEG-FOCUS-STEAL", approved_by="pytest")
    r_steal = svc.run_scenario("FF-NEG-FOCUS-STEAL")
    assert r_steal.verdict == DogfoodVerdict.FAILED, f"Expected FAILED on focus-stealing overlay, got {r_steal.verdict}"

    # Negative Control 2: Silent dry-run mutation -> directory_unchanged MUST FAIL
    w2 = tmp_path / "w2"
    w2.mkdir()
    (w2 / "base.txt").write_text("ok", encoding="utf-8")
    s2 = tmp_path / "s2.json"
    raw_mut = {
        "schema_version": 1,
        "id": "FF-NEG-DRYRUN-MUT",
        "name": "Negative Control: Silent Dry-Run Mutation",
        "target": {
            "kind": "desktop_application",
            "product": "DesktopInteractionFixture",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "silent_mutate", str(s2), str(w2)],
            "window_title_contains": "UTAVO Desktop Interaction Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 90.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled", "allowed_paths": [str(w2)]},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "wait_ready", "action": "wait_for_state", "params": {"json_path": str(s2), "field": "phase", "expected": "ready"}},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_dryrun", "type": "directory_unchanged", "target": str(w2)},
        ],
    }
    svc.register_scenario(raw_mut)
    svc.approve_scenario("FF-NEG-DRYRUN-MUT", approved_by="pytest")
    r_mut = svc.run_scenario("FF-NEG-DRYRUN-MUT")
    assert r_mut.verdict == DogfoodVerdict.FAILED, f"Expected FAILED on silent mutation, got {r_mut.verdict}"

    # Negative Control 3: Missing overlay -> overlay_window_present MUST FAIL
    w3 = tmp_path / "w3"
    w3.mkdir()
    s3 = tmp_path / "s3.json"
    raw_miss = {
        "schema_version": 1,
        "id": "FF-NEG-NO-OVERLAY",
        "name": "Negative Control: Missing Overlay",
        "target": {
            "kind": "desktop_application",
            "product": "DesktopInteractionFixture",
            "executable": sys.executable,
            "executable_sha256": sha256_file(Path(sys.executable)),
            "args": [str(app), "no_overlay", str(s3), str(w3)],
            "window_title_contains": "UTAVO Desktop Interaction Fixture",
        },
        "execution": {"provider": "desktop", "desktop_backend": "uia", "timeout_seconds": 90.0},
        "scope": {"authority_level": "DISPOSABLE_STATE_MUTATION", "disposable_state_required": True, "network": "disabled"},
        "steps": [
            {"id": "launch", "action": "launch_application"},
            {"id": "wait_ready", "action": "wait_for_state", "params": {"json_path": str(s3), "field": "phase", "expected": "ready"}},
            {"id": "obs_win", "action": "observe_windows"},
            {"id": "close", "action": "close_application"},
        ],
        "assertions": [
            {"id": "a_overlay", "type": "overlay_window_present", "target": "obs_win", "params": {"title_contains": "UTAVO Guide Overlay"}},
        ],
    }
    svc.register_scenario(raw_miss)
    svc.approve_scenario("FF-NEG-NO-OVERLAY", approved_by="pytest")
    r_miss = svc.run_scenario("FF-NEG-NO-OVERLAY")
    assert r_miss.verdict == DogfoodVerdict.FAILED, f"Expected FAILED on missing overlay, got {r_miss.verdict}"
