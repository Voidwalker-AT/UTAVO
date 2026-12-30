from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import pytest

from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.models import DOGFOOD_SCHEMA_VERSION, validate_scenario_dict
from utavo.dogfood.provider_base import DogfoodInteractionProvider, ProviderCapabilityReport
from utavo.dogfood.process_tree import OwnedProcessIdentity, terminate_owned_process_tree


def _make_minimal_evidence_run(
    tmp_path: Path,
    *,
    auth_pid: int = 1234,
    auth_hwnd: int = 1001,
    auth_ct: float = 1700000000.0,
    act_target: Dict[str, Any],
    step_verdict: str = "PASSED",
) -> Path:
    ev = tmp_path / "ev"
    (ev / "steps").mkdir(parents=True, exist_ok=True)
    run_json = {
        "run_id": "dfrun-test-f1",
        "scenario_id": "test-f1",
        "started_at": "2026-12-30T10:00:00+00:00",
        "finished_at": "2026-12-30T10:00:10+00:00",
        "verdict": "PASSED",
        "launched_process_identities": [
            {"pid": auth_pid, "creation_time": auth_ct, "ownership": "UTAVO_CREATED"}
        ],
        "step_results": [
            {
                "step_id": "s_click",
                "action": "click",
                "verdict": step_verdict,
                "observation": {
                    "ok": step_verdict == "PASSED",
                    "input_dispatch_provenance": {
                        "dispatch_timestamp_utc": "2026-12-30T10:00:03+00:00",
                        "completion_timestamp_utc": "2026-12-30T10:00:04+00:00",
                        "authorized_target": {
                            "pid": auth_pid,
                            "hwnd": auth_hwnd,
                            "creation_time": auth_ct,
                            "allowed_pids": [auth_pid],
                        },
                        "actual_dispatch_target": act_target,
                        "provenance_status": "VERIFIED",
                    },
                },
            }
        ],
    }
    (ev / "run.json").write_text(json.dumps(run_json), encoding="utf-8")
    (ev / "action_trace.json").write_text(json.dumps(run_json["step_results"]), encoding="utf-8")
    (ev / "steps.json").write_text(json.dumps(run_json["step_results"]), encoding="utf-8")
    (ev / "scenario.json").write_text(json.dumps({"id": "test-f1", "execution": {"provider": "desktop"}}), encoding="utf-8")
    return ev


def _has_issue(report: Dict[str, Any], code: str) -> bool:
    return any(i.get("code") == code for i in (report.get("issues") or []))


def test_f1_authorized_child_root_hwnd_passes(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": 2002, "root_hwnd": 1001,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert not _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_authorized_child_ancestor_list_passes(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 3003, "control_hwnd": 3003, "root_hwnd": None,
            "ancestor_hwnds": [3003, 2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "win32_message",
        },
    )
    rep = audit_run_evidence(ev)
    assert not _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_unrelated_same_pid_window_rejected(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 9009, "control_hwnd": 9009, "root_hwnd": 9000,
            "ancestor_hwnds": [9009, 9000], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_missing_lineage_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_forged_boolean_or_invalid_lineage_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "root_hwnd": True,
            "ancestor_hwnds": ["not_an_int", False, -5], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_mismatched_control_hwnd_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": 4004, "root_hwnd": 1001,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_f1_wrong_creation_time_rejected(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": 2002, "root_hwnd": 1001,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700009999.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert any(i.get("code") in {"process_creation_time_mismatch", "self_defined_authorization_rejected", "actual_creation_time_mismatch"} for i in rep["issues"]), rep["issues"]


def test_f1_wrong_pid_rejected(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 5678, "hwnd": 2002, "control_hwnd": 2002, "root_hwnd": 1001,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_target"), rep["issues"]


class _StubProvider(DogfoodInteractionProvider):
    name = "stub"

    def __init__(self, close_res: Dict[str, Any]):
        super().__init__()
        self._stub_close_res = close_res

    def capabilities(self) -> ProviderCapabilityReport:
        return ProviderCapabilityReport(provider="stub", available=True)

    def execute_action(self, *args, **kwargs):
        raise NotImplementedError

    def close(self, *, close_owned_application=None, terminate_descendants=None) -> Dict[str, Any]:
        return dict(self._stub_close_res)


def _base_close_res(**overrides: Any) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "owned_pids_terminated": [], "residual_pids": [], "unverified_pids": [],
        "kept_alive_pids": [], "detached_pids": [], "errors": [],
        "cleanup_state": "CLEANUP_CONFIRMED",
    }
    d.update(overrides)
    return d


@pytest.mark.parametrize(
    "label,close_res,remove_disposable,close_owned,expect_exists,expect_reason,expect_ownership",
    [
        ("remove_false", _base_close_res(), False, True, True, "remove_disposable_false", "UNKNOWN"),
        ("kept_alive_owned", _base_close_res(cleanup_state="KEPT_ALIVE", kept_alive_pids=[111]), True, False, True, "kept_alive_owned_process", "OWNED"),
        ("detached_with_pids", _base_close_res(cleanup_state="DETACHED", detached_pids=[222]), True, False, True, "detached_process_may_hold_handles", "NON_OWNED_DETACHED"),
        ("detached_pids_even_close_true", _base_close_res(cleanup_state="CLEANUP_CONFIRMED", detached_pids=[333]), True, True, True, "detached_process_may_hold_handles", "NON_OWNED_DETACHED"),
        ("detached_state_no_pids", _base_close_res(cleanup_state="DETACHED", detached_pids=[]), True, False, True, "detached_process_may_hold_handles", "NON_OWNED_DETACHED"),
        ("clean_exit_removed", _base_close_res(cleanup_state="CLEANUP_CONFIRMED", owned_pids_terminated=[444]), True, True, False, None, None),
        ("remove_false_with_kept", _base_close_res(cleanup_state="KEPT_ALIVE", kept_alive_pids=[555]), False, False, True, "remove_disposable_false", "OWNED"),
        ("remove_false_with_detached", _base_close_res(cleanup_state="DETACHED", detached_pids=[666]), False, False, True, "remove_disposable_false", "NON_OWNED_DETACHED"),
    ],
)
def test_f2_f3_disposable_retention_matrix(
    tmp_path: Path, label: str, close_res: Dict[str, Any], remove_disposable: bool,
    close_owned: bool, expect_exists: bool, expect_reason: str | None, expect_ownership: str | None,
):
    d = tmp_path / f"disp_{label}"
    d.mkdir()
    (d / "marker.txt").write_text("keep", encoding="utf-8")
    prov = _StubProvider(close_res)
    out = prov.cleanup(d, remove_disposable=remove_disposable, close_owned_application=close_owned)
    assert d.exists() is expect_exists
    assert out["succeeded"] is True
    if expect_exists:
        assert out["disposable_paths_removed"] == []
        assert out["residual_paths"] == []
        assert len(out["retained_paths"]) == 1
        rec = out["retained_paths"][0]
        assert rec["path"] == str(d)
        assert rec["reason"] == expect_reason
        assert rec["ownership"] == expect_ownership
        assert isinstance(rec["associated_pids"], list)
        assert bool(rec["safe_release_hint"])
    else:
        assert out["disposable_paths_removed"] == [str(d)]
        assert out["retained_paths"] == []
        assert out["residual_paths"] == []


def test_f2_f3_rmtree_failure_records_residual(tmp_path: Path):
    d = tmp_path / "disp_err"
    d.mkdir()
    prov = _StubProvider(_base_close_res())
    with patch("utavo.dogfood.provider_base.shutil.rmtree", side_effect=PermissionError("locked")):
        out = prov.cleanup(d, remove_disposable=True, close_owned_application=True)
    assert d.exists()
    assert out["succeeded"] is False
    assert out["residual_paths"] == [str(d)]
    assert out["retained_paths"] == []


def test_minor3_already_exited_not_in_terminated_pids():
    ident = OwnedProcessIdentity(pid=99999, creation_time=1700000000.0, depth=0, role="root", ownership="UTAVO_CREATED")
    res = terminate_owned_process_tree(
        owned_identities={99999: ident},
        close_owned_application=True,
        terminate_descendants=True,
    )
    assert 99999 not in res["owned_pids_terminated"]
    disps = res.get("process_dispositions") or []
    assert any(d.get("pid") == 99999 and d.get("disposition") == "ALREADY_EXITED" for d in disps)


def _base_scenario(steps: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "schema_version": DOGFOOD_SCHEMA_VERSION,
        "id": "sc-hardening-test",
        "name": "Hardening Validation Test",
        "target": {"kind": "desktop_application", "product": "Demo"},
        "execution": {"provider": "desktop", "session_mode": "observation_only"},
        "steps": steps,
        "assertions": [],
    }


def test_gpt_ut_151_01_raw_send_keys_rejected_early():
    sc, res = validate_scenario_dict(_base_scenario([{"id": "k1", "action": "send_keys", "value": "{ENTER}"}]))
    assert not res.valid
    assert any(i.code == "invalid_send_keys_syntax" and "Enter" in i.message for i in res.issues)


def test_gpt_ut_151_01_canonical_send_keys_accepted():
    sc, res = validate_scenario_dict(_base_scenario([{"id": "k1", "action": "send_keys", "value": "Enter"}]))
    assert res.valid, res.issues


def test_gpt_ut_151_02_continue_on_error_input_warning_non_blocking():
    sc, res = validate_scenario_dict(_base_scenario([
        {"id": "k1", "action": "send_keys", "value": "Enter", "continue_on_error": True}
    ]))
    assert res.valid, res.issues
    assert any(i.code == "continue_on_error_on_input_step" and i.severity == "warning" for i in res.issues)


# --- V1.5.2-RC1: Windowless / Non-windowless / Reparse-point controls ---

def test_v152_win32_message_missing_control_hwnd_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": None, "root_hwnd": 1001,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "win32_message",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_v152_uia_pattern_windowless_element_passes_with_verified_root(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 1001, "control_hwnd": None, "windowless_element": True,
            "root_hwnd": 1001, "ancestor_hwnds": [1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert not _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_v152_contradictory_root_vs_ancestors_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": 2002, "root_hwnd": 9999,
            "ancestor_hwnds": [2002, 1001], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]


def test_v152_reparse_point_refused_in_cleanup(tmp_path: Path):
    d = tmp_path / "disp_reparse"
    d.mkdir()
    (d / "file.txt").write_text("x", encoding="utf-8")
    prov = _StubProvider(_base_close_res())
    with patch("utavo.dogfood.provider_base._contains_reparse_point", return_value=True):
        out = prov.cleanup(d, remove_disposable=True, close_owned_application=True)
    assert d.exists()
    assert out["succeeded"] is False
    assert out["cleanup_reason_code"] == "REPARSE_POINT_REFUSED"
    assert out["residual_paths"] == [str(d)]


# --- V1.5.2-RC2: Unreadable dir walk, empty ancestors, authoritative root override ---

def test_v152_rc2_unreadable_subdir_walk_error_fails_closed(tmp_path: Path):
    from utavo.dogfood.provider_base import _contains_reparse_point
    d = tmp_path / "disp_unreadable"
    d.mkdir()
    sub = d / "locked"
    sub.mkdir()

    def _fake_walk(root, followlinks=False, onerror=None):
        if onerror is not None:
            onerror(PermissionError("Access denied"))
        yield str(root), ["locked"], []

    with patch("utavo.dogfood.provider_base.os.walk", side_effect=_fake_walk):
        assert _contains_reparse_point(d) is True


def test_v152_rc2_cleanup_refuses_unreadable_subdir(tmp_path: Path):
    d = tmp_path / "disp_locked"
    d.mkdir()
    (d / "keep.txt").write_text("safe", encoding="utf-8")
    prov = _StubProvider(_base_close_res())

    def _fake_walk(root, followlinks=False, onerror=None):
        if onerror is not None:
            onerror(PermissionError("Access denied"))
        yield str(root), [], ["keep.txt"]

    with patch("utavo.dogfood.provider_base.os.walk", side_effect=_fake_walk):
        out = prov.cleanup(d, remove_disposable=True, close_owned_application=True)
    assert d.exists()
    assert out["succeeded"] is False
    assert out["cleanup_reason_code"] == "REPARSE_POINT_REFUSED"
    assert out["residual_paths"] == [str(d)]


def test_v152_rc2_empty_ancestors_with_control_hwnd_fails_closed(tmp_path: Path):
    ev = _make_minimal_evidence_run(
        tmp_path,
        act_target={
            "pid": 1234, "hwnd": 2002, "control_hwnd": 2002, "root_hwnd": 1001,
            "ancestor_hwnds": [], "creation_time": 1700000000.0,
            "identity_source": "uia_element_identity", "dispatch_channel": "uia_pattern",
        },
    )
    rep = audit_run_evidence(ev)
    assert _has_issue(rep, "unauthorized_dispatch_hwnd"), rep["issues"]
