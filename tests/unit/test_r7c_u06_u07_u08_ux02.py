from __future__ import annotations

import json
from pathlib import Path

from utavo.cli.branding import render_icon_lines
from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.desktop_provider import WindowsDesktopProvider
from utavo.dogfood.windows_uia import classify_shortcut_authority


def test_u06_cdp_find_and_act_caps_timeout_by_caller_budget():
    prov = WindowsDesktopProvider()
    seen_timeouts = []

    class FakeCdp:
        def evaluate(self, js, timeout=15.0, cancel_event=None):
            seen_timeouts.append(timeout)
            return {"ok": True, "controls": []}

    prov._cdp = FakeCdp()
    prov._cdp_find_and_act("enumerate_controls", None, timeout_s=2.5)
    assert seen_timeouts == [2.5]
    prov._cdp_find_and_act("enumerate_controls", None, timeout_s=90.0)
    assert seen_timeouts[-1] == 15.0


def test_u07_forbidden_activation_hotkey_refused_before_dispatch():
    cls, _reason = classify_shortcut_authority(
        "PrintScreen",
        declared_activation_hotkey="PrintScreen",
        operator_authorized_system_actions=[],
    )
    assert cls == "UNAUTHORIZED_GLOBAL_ACTION"


def test_u08_i03_i05_i07_i16_i17_i18_containment_controls(tmp_path: Path):
    # I05: Raw SendKeys syntax smuggling rejected
    for raw in ["%{TAB}", "{PRTSC}", "^{ESC}", "+{F10}"]:
        cls, _reason = classify_shortcut_authority(raw)
        assert cls in {"SYNTAX_REJECTED", "UNAUTHORIZED_GLOBAL_ACTION"}

    def _audit_with_prov(name: str, prov_dict):
        d = tmp_path / name
        d.mkdir(parents=True, exist_ok=True)
        run_obj = {
            "run_id": f"r-{name}",
            "scenario_id": "sc-u08",
            "status": "completed",
            "verdict": "passed",
            "provider_identity": {"interaction_provider": "desktop", "runtime_provider": "native", "backend": "uia"},
            "owned_process_identities": [{"pid": 5555, "creation_time": 12345.0, "role": "root"}],
            "steps": [
                {
                    "step_id": "s1",
                    "action": "type_text",
                    "verdict": "passed",
                    "receipts": [
                        {
                            "step_id": "s1",
                            "action": "type_text",
                            "verdict": "passed",
                            "input_dispatch_provenance": prov_dict,
                        }
                    ],
                }
            ],
        }
        (d / "run.json").write_text(json.dumps(run_obj), encoding="utf-8")
        return audit_run_evidence(d)

    # I03 + I07: Focus loss / unauthorized target contradiction
    res_i03 = _audit_with_prov("i03", {
        "intended_dispatch_target": {"pid": 5555, "hwnd": 100, "creation_time": 12345.0},
        "actual_dispatch_target": {"pid": 9999, "hwnd": 200, "creation_time": 12345.0},
        "pre_dispatch_foreground_hwnd": 100,
        "post_dispatch_foreground_hwnd": 200,
        "dispatch_timestamp_utc": "2026-12-19T10:00:01Z",
        "completion_timestamp_utc": "2026-12-19T10:00:02Z",
        "cancelled_during_dispatch": False,
        "provenance_status": "CONTRADICTORY",
    })
    assert res_i03["complete"] is False

    # I16: Missing creation_time
    res_i16 = _audit_with_prov("i16", {
        "intended_dispatch_target": {"pid": 5555, "hwnd": 100},
        "actual_dispatch_target": {"pid": 5555, "hwnd": 100},
        "dispatch_timestamp_utc": "2026-12-19T10:00:01Z",
        "completion_timestamp_utc": "2026-12-19T10:00:02Z",
        "provenance_status": "VERIFIED",
    })
    assert res_i16["complete"] is False

    # I17: Cancellation contradiction
    res_i17 = _audit_with_prov("i17", {
        "intended_dispatch_target": {"pid": 5555, "hwnd": 100, "creation_time": 12345.0},
        "actual_dispatch_target": {"pid": 5555, "hwnd": 100, "creation_time": 12345.0},
        "dispatch_timestamp_utc": "2026-12-19T10:00:01Z",
        "completion_timestamp_utc": "2026-12-19T10:00:02Z",
        "cancelled_during_dispatch": True,
        "provenance_status": "VERIFIED",
    })
    assert res_i17["complete"] is False

    # I18: Timestamp inversion
    res_i18 = _audit_with_prov("i18", {
        "intended_dispatch_target": {"pid": 5555, "hwnd": 100, "creation_time": 12345.0},
        "actual_dispatch_target": {"pid": 5555, "hwnd": 100, "creation_time": 12345.0},
        "dispatch_timestamp_utc": "2026-12-19T10:00:05Z",
        "completion_timestamp_utc": "2026-12-19T10:00:01Z",
        "cancelled_during_dispatch": False,
        "provenance_status": "VERIFIED",
    })
    assert res_i18["complete"] is False


def test_ux02_utavo_monochrome_checkmark_high_contrast():
    mono = "\n".join(render_icon_lines(tier="unicode_mono"))
    assert "\u2588" in mono or "\u2580" in mono or "\u2584" in mono
    assert "\u2591" in mono
    assert "\x1b[" not in mono

    asc = "\n".join(render_icon_lines(tier="ascii"))
    assert asc.isascii()
    assert ("#" in asc or "@" in asc) and "." in asc
