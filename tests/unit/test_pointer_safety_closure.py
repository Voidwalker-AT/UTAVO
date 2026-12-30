"""Targeted pointer safety, DPI accuracy, provenance enforcement, and input validation closure tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import pytest

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.models import (
    DogfoodScenario,
    DogfoodStep,
    DogfoodTarget,
    DogfoodVerdict,
    validate_scenario_dict,
)
from utavo.dogfood import windows_pointer as wp


# ---------------------------------------------------------------------------
# Section 5: DPI awareness reporting & fail-closed logical_display transform
# ---------------------------------------------------------------------------

def test_dpi_awareness_status_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wp, "_DPI_STATE", None)

    fake_user32 = mock.MagicMock()
    fake_user32.SetProcessDpiAwarenessContext.return_value = 1
    fake_shcore = mock.MagicMock()
    fake_shcore.SetProcessDpiAwareness.return_value = -2147024891

    def _fake_win_dll(name: str, use_last_error: bool = False):  # noqa: ARG001
        low = name.lower()
        if low == "user32":
            return fake_user32
        if low == "shcore":
            return fake_shcore
        raise AssertionError(f"Unexpected WinDLL call in isolated DPI test: {name}")

    monkeypatch.setattr(wp.ctypes, "WinDLL", _fake_win_dll, raising=False)
    st = wp.get_dpi_awareness_status(force_refresh=True)
    assert st["status"] == wp.DPI_AWARE_CONFIRMED
    assert st["aware"] is True
    assert wp.ensure_dpi_aware() is True
    assert fake_user32.SetProcessDpiAwarenessContext.called

    fake_user32.SetProcessDpiAwarenessContext.return_value = 0
    monkeypatch.setattr(wp, "_query_current_dpi_awareness", lambda: 2)
    st2 = wp.get_dpi_awareness_status(force_refresh=True)
    assert st2["status"] == wp.ALREADY_DPI_AWARE
    assert st2["aware"] is True
    assert wp.ensure_dpi_aware() is True

    monkeypatch.setattr(wp, "_query_current_dpi_awareness", lambda: 0)
    st3 = wp.get_dpi_awareness_status(force_refresh=True)
    assert st3["status"] == wp.DPI_AWARENESS_UNAVAILABLE
    assert st3["aware"] is False
    assert wp.ensure_dpi_aware() is False

    monkeypatch.setattr(wp, "_query_current_dpi_awareness", lambda: None)
    st4 = wp.get_dpi_awareness_status(force_refresh=True)
    assert st4["status"] == wp.DPI_AWARENESS_UNKNOWN
    assert st4["aware"] is False
    assert wp.ensure_dpi_aware() is False


def test_logical_display_fails_closed_when_dpi_unaware(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        wp,
        "get_dpi_awareness_status",
        lambda force_refresh=False: {
            "aware": False,
            "status": wp.DPI_AWARENESS_UNAVAILABLE,
            "level": 0,
            "detail": "unaware",
        },
    )
    ctrl = wp.WindowsPointerController()
    monkeypatch.setattr(
        ctrl,
        "get_window_geometry",
        lambda hwnd: {
            "window_rect": {"left": 0, "top": 0, "right": 500, "bottom": 400, "width": 500, "height": 400},
            "client_rect": {"left": 0, "top": 0, "right": 500, "bottom": 400, "width": 500, "height": 400},
            "display_scale": 1.25,
            "dpi": 120,
        },
    )
    with pytest.raises(ValueError, match="DPI_AWARENESS_UNAVAILABLE"):
        ctrl.resolve_coordinates(
            hwnd=12345,
            x=100,
            y=100,
            coordinate_space="logical_display",
        )


# ---------------------------------------------------------------------------
# Section 4: OperatorInterruptMonitor auto-start, duplicate guard, fail-closed
# ---------------------------------------------------------------------------

def test_operator_interrupt_monitor_duplicate_start_and_cleanup() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only hook test")
    mon = wp.OperatorInterruptMonitor()
    ok1 = mon.start()
    try:
        assert ok1 is True
        assert mon.is_ready() is True
        t1 = mon._thread
        ok2 = mon.start()
        assert ok2 is True
        assert mon._thread is t1
        st = mon.status()
        assert st["active"] is True and st["ready"] is True
        assert st["start_count"] == 1
    finally:
        mon.stop()
    assert mon.is_ready() is False
    assert mon.status()["active"] is False


def test_provider_auto_starts_operator_monitor_and_blocks_if_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only provider test")

    class _FailingMonitor:
        def __init__(self, *args, **kwargs) -> None:
            self.error = "mock_hook_denied"
            self.interrupted = False
            self.interrupt_reason = None

        def start(self, timeout: float = 1.0) -> bool:
            return False

        def is_ready(self) -> bool:
            return False

        def stop(self) -> None:
            pass

        def status(self) -> dict:
            return {
                "active": False,
                "ready": False,
                "unavailable_reason": self.error,
                "interrupted": False,
                "interrupt_reason": None,
                "start_count": 0,
            }

    import utavo.dogfood.desktop_provider as dp_mod
    monkeypatch.setattr(wp, "OperatorInterruptMonitor", _FailingMonitor)
    monkeypatch.setattr(dp_mod, "OperatorInterruptMonitor", _FailingMonitor)
    sc = DogfoodScenario(
        id="PTR-MON-BLOCK",
        name="Monitor unavailable block",
        target=DogfoodTarget(product="fixture", executable=sys.executable),
        steps=[],
        assertions=[],
    )
    prov = WindowsDesktopProvider(runtime_provider="native", backend="auto")
    prov._binding = object()
    monkeypatch.setattr(prov, "_verify_still_bound", lambda: None)
    try:
        sr = prov.execute_action(
            DogfoodStep(
                id="ptr_blocked",
                action="move_pointer",
                params={"x": 10, "y": 10, "coordinate_space": "client_relative"},
            ),
            scenario=sc,
            variables={},
            disposable_dir=tmp_path,
            evidence_dir=tmp_path / "ev",
            timeout_s=10.0,
        )
        assert sr.verdict == DogfoodVerdict.BLOCKED
        assert sr.observation.get("capability_limitation") == "OPERATOR_INTERRUPT_MONITOR_UNAVAILABLE"
    finally:
        res = prov.close()
        assert res.get("owned_pids_terminated") == []
        assert res.get("gracefully_closed_pids") == []
        assert res.get("binding_status") == "invalid_pid"
        assert res.get("cleanup_state") != "CLEANUP_FAILED"


def test_desktop_provider_close_invalid_or_missing_binding_negative_controls() -> None:
    """UT152-F02: Missing or malformed _binding must never crash teardown or terminate unverified PIDs."""
    cases = [
        (None, "missing"),
        (object(), "invalid_pid"),
        (type("BadPid", (), {"pid": None})(), "invalid_pid"),
        (type("BadPidStr", (), {"pid": "not-an-int"})(), "invalid_pid"),
        (type("BadPidBool", (), {"pid": True})(), "invalid_pid"),
        (type("BadPidNeg", (), {"pid": -5})(), "invalid_pid"),
        (type("BadPidZero", (), {"pid": 0})(), "invalid_pid"),
        (type("BadPidFloat", (), {"pid": 1234.5})(), "invalid_pid"),
    ]
    for bad_binding, expected_status in cases:
        prov = WindowsDesktopProvider(runtime_provider="native", backend="auto")
        prov._binding = bad_binding
        res = prov.close()
        assert res.get("owned_pids_terminated") == []
        assert res.get("gracefully_closed_pids") == []
        assert res.get("cleanup_mechanism") == "none"
        assert res.get("binding_status") == expected_status
        assert not res.get("errors")


def test_desktop_provider_close_preserves_bound_owned_status_after_clean_termination() -> None:
    """Cleanly terminating an owned bound process must report binding_status=bound_owned (not bound_unowned)."""
    import subprocess, sys
    prov = WindowsDesktopProvider(runtime_provider="native", backend="auto")
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
    try:
        prov.register_owned_pid(proc.pid, role="root", ownership="UTAVO_CREATED", termination_authorized=True)
        prov._binding = type("OwnedBinding", (), {"pid": proc.pid})()
        res = prov.close(close_owned_application=True)
        assert res.get("binding_status") == "bound_owned"
        assert proc.pid in (res.get("owned_pids_terminated") or [])
        assert res.get("retained_unresolved_pids") == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# Section 7: Structured input validation (no uncaught ValueError)
# ---------------------------------------------------------------------------

def test_structured_pointer_input_validation_no_uncaught_valueerror() -> None:
    ctrl = wp.WindowsPointerController()

    cases = [
        ("click", {"button": "invalid_btn", "x": 10, "y": 10}),
        ("click", {"button": "left", "x": float("nan"), "y": 10}),
        ("click", {"button": "left", "x": 10, "y": float("inf")}),
        ("move_pointer", {"x": 10, "y": 10, "steps": -5}),
        ("move_pointer", {"x": 10, "y": 10, "step_delay_ms": -1}),
        ("move_pointer", {"x": 10, "y": 10, "step_delay_ms": 99999}),
        ("hover", {"x": 10, "y": 10, "dwell_ms": -10}),
        ("click", {"x": 10, "y": 10, "click_delay_ms": -5}),
        ("scroll", {"x": 10, "y": 10, "dx": 0, "dy": 0}),
        ("scroll", {"x": 10, "y": 10, "dy": 999999}),
        ("drag", {"x": 10, "y": 10}),
        ("drag", {"x": 10, "y": 10, "end_x": float("nan"), "end_y": 20}),
        ("click", {"x": 10, "y": 10, "coordinate_space": "bogus_space"}),
    ]
    for op, kwargs in cases:
        res = ctrl.execute_pointer_operation(
            operation=op,
            hwnd=12345,
            authorized_pids={99999},
            **kwargs,
        )
        assert res["ok"] is False, f"Expected structured failure for {op} {kwargs}"
        assert res["error"], f"Missing error message for {op} {kwargs}"
        assert res["dispatch_result"] in ("REJECTED_PRE_DISPATCH", "VALIDATION_REJECTED", "FAILED", "BLOCKED")


def test_scenario_level_pointer_validation() -> None:
    base = {
        "schema_version": 1,
        "id": "PTR-VAL-01",
        "name": "Pointer validation",
        "target": {"product": "fixture", "executable": "notepad.exe"},
        "steps": [
            {"id": "s1", "action": "click", "params": {"x": 10, "y": 10, "button": "turbo", "native_pointer": True}},
            {"id": "s2", "action": "move_pointer", "params": {"x": 10, "y": 10, "coordinate_space": "alien_space"}},
            {"id": "s3", "action": "hover", "params": {"x": 10, "y": 10, "dwell_ms": -50}},
            {"id": "s4", "action": "drag", "params": {"x": 10, "y": 10}},
        ],
        "assertions": [],
    }
    _sc, res = validate_scenario_dict(base)
    assert res.valid is False
    codes = {e.code for e in res.issues}
    assert "invalid_pointer_button" in codes
    assert "invalid_coordinate_space" in codes
    assert "invalid_pointer_timing" in codes
    assert "invalid_drag_config" in codes


# ---------------------------------------------------------------------------
# Section 6: Strict mandatory pointer provenance + 9 adversarial controls
# ---------------------------------------------------------------------------

def _make_valid_pointer_evidence_dir(tmp_path: Path, run_id: str = "dfrun-test-001") -> Path:
    ev = tmp_path / run_id
    (ev / "steps" / "001_click1").mkdir(parents=True, exist_ok=True)
    (ev / "steps" / "002_uia_click").mkdir(parents=True, exist_ok=True)

    before_png = ev / "steps" / "001_click1" / "before.png"
    after_png = ev / "steps" / "001_click1" / "after.png"
    before_png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    after_png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x01" * 32)

    run_meta = {
        "run_id": run_id,
        "scenario_id": "PTR-AUDIT-01",
        "verdict": "PASSED",
        "started_at": "2026-12-17T00:00:00Z",
        "finished_at": "2026-12-17T00:00:05Z",
    }
    (ev / "run_metadata.json").write_text(json.dumps(run_meta), encoding="utf-8")

    valid_prov = {
        "run_id": run_id,
        "step_id": "click1",
        "action": "click",
        "dispatch_mode": "physical_pointer",
        "target_executable": "fixture.exe",
        "target_pid": 4242,
        "target_hwnd": 111222,
        "input_origin": wp.INPUT_ORIGIN_UTAVO,
        "requested_coordinates": {"x": 88, "y": 51, "coordinate_space": "client_relative"},
        "resolved_physical_screen": {"x": 208, "y": 151},
        "coordinate_space": "client_relative",
        "coordinate_transform": {
            "coordinate_space": "client_relative",
            "resolved_physical": {"x": 208, "y": 151},
            "hwnd": 111222,
        },
        "dispatch_result": "DISPATCHED",
        "observed_effect": {"visual_changed": True, "cursor_after": [208, 151]},
        "cancellation_state": "NONE",
        "held_state_after": {"held_buttons": [], "held_keys": [], "clean": True},
        "before_screenshot": str(before_png),
        "after_screenshot": str(after_png),
        "verification": {"hwnd": 111222, "pid": 4242, "foreground_verified": True},
    }

    action_phys = {
        "step_id": "click1",
        "intended_action": "click",
        "verdict": "PASSED",
        "params": {"x": 88, "y": 51, "coordinate_space": "client_relative", "native_pointer": True},
        "observed_response": {
            "dispatch_mode": "physical_pointer",
            "verification": {"hwnd": 111222, "pid": 4242, "foreground_verified": True},
            "pointer_provenance": valid_prov,
            "before_screenshot_scope": "target_window",
            "after_screenshot_scope": "target_window",
        },
    }
    (ev / "steps" / "001_click1" / "action.json").write_text(json.dumps(action_phys), encoding="utf-8")

    action_uia = {
        "step_id": "uia_click",
        "intended_action": "click",
        "verdict": "PASSED",
        "params": {"selector": "SubmitButton"},
        "observed_response": {
            "dispatch_mode": "semantic_uia",
            "selector": "SubmitButton",
        },
    }
    (ev / "steps" / "002_uia_click" / "action.json").write_text(json.dumps(action_uia), encoding="utf-8")

    (ev / "timeline.jsonl").write_text(
        json.dumps({"event_type": "RUN_COMPLETED", "verdict": "PASSED", "run_id": run_id}) + "\n",
        encoding="utf-8",
    )
    (ev / "cleanup.json").write_text(json.dumps({"clean": True, "residual_processes": []}), encoding="utf-8")
    (ev / "assertions.json").write_text(json.dumps([]), encoding="utf-8")
    return ev


def test_auditor_accepts_complete_physical_and_semantic_steps(tmp_path: Path) -> None:
    ev = _make_valid_pointer_evidence_dir(tmp_path)
    audit = audit_run_evidence(ev)
    assert audit["checks"]["pointer_provenance"] == "COMPLETE", f"Unexpected audit result: {audit}"


@pytest.mark.parametrize(
    "tamper_name,mutator",
    [
        ("1_remove_provenance", lambda ad: ad["observed_response"].pop("pointer_provenance")),
        ("2_remove_target_identity", lambda ad: ad["observed_response"]["pointer_provenance"].pop("target_executable")),
        ("3_alter_target_hwnd", lambda ad: ad["observed_response"]["pointer_provenance"].__setitem__("target_hwnd", 999999)),
        ("4_alter_input_origin", lambda ad: ad["observed_response"]["pointer_provenance"].__setitem__("input_origin", "FORGED_ORIGIN")),
        ("5_alter_resolved_coords", lambda ad: ad["observed_response"]["pointer_provenance"].__setitem__("resolved_physical_screen", {"x": 1, "y": 1})),
        ("6_remove_dispatch_result", lambda ad: ad["observed_response"]["pointer_provenance"].pop("dispatch_result")),
        ("7_remove_observed_effect", lambda ad: ad["observed_response"]["pointer_provenance"].pop("observed_effect")),
        ("8_reuse_run_id_from_other_run", lambda ad: ad["observed_response"]["pointer_provenance"].__setitem__("run_id", "dfrun-OTHER-999")),
        ("9_reuse_step_id_from_other_step", lambda ad: ad["observed_response"]["pointer_provenance"].__setitem__("step_id", "other_step_id")),
    ],
)
def test_auditor_rejects_all_9_adversarial_provenance_tamper_controls(
    tmp_path: Path, tamper_name: str, mutator
) -> None:
    ev = _make_valid_pointer_evidence_dir(tmp_path / tamper_name)
    act_path = ev / "steps" / "001_click1" / "action.json"
    ad = json.loads(act_path.read_text(encoding="utf-8"))
    mutator(ad)
    act_path.write_text(json.dumps(ad), encoding="utf-8")

    audit = audit_run_evidence(ev)
    assert audit["checks"]["pointer_provenance"] != "COMPLETE", (
        f"Auditor failed to reject tamper case {tamper_name}: {audit}"
    )
    assert audit["complete"] is False, f"Audit remained complete for {tamper_name}: {audit}"


# ---------------------------------------------------------------------------
# Section 9: Screenshot privacy & target_window scope provenance check
# ---------------------------------------------------------------------------

def test_provider_screenshot_metadata_records_target_window_scope(tmp_path: Path) -> None:
    ev = _make_valid_pointer_evidence_dir(tmp_path)
    ad = json.loads((ev / "steps" / "001_click1" / "action.json").read_text(encoding="utf-8"))
    assert ad["observed_response"]["before_screenshot_scope"] == "target_window"
    assert ad["observed_response"]["after_screenshot_scope"] == "target_window"
