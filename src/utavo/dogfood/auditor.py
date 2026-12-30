"""Independent Evidence Completeness Auditor for UTAVO Dogfood runs."""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import SUPPORTED_CAPTURE_SCOPES, is_valid_sha256, utc_now_iso
from .recorder import MATERIAL_GUI_ACTIONS, validate_png_file
from .safety import sha256_file


def _parse_iso_ts(val: Any):
    if not isinstance(val, str) or not val.strip():
        return None
    from datetime import datetime
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            return None
        return dt
    except Exception:
        return None


def _load_json(path: Path) -> TupleOrNone:
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:
        return None, str(exc)


TupleOrNone = Any


def audit_run_evidence(evidence_dir: Path) -> Dict[str, Any]:
    """Independently inspect persisted run evidence on disk and evaluate completeness & consistency."""
    issues: List[Dict[str, Any]] = []
    checks: Dict[str, str] = {}

    def _add_issue(code: str, severity: str, message: str, path: Optional[str] = None) -> None:
        issues.append({"code": code, "severity": severity, "message": message, "path": path})

    if not evidence_dir.is_dir():
        _add_issue("missing_evidence_dir", "error", f"Evidence directory does not exist: {evidence_dir}")
        return {
            "audited_at_utc": utc_now_iso(),
            "evidence_dir": str(evidence_dir),
            "complete": False,
            "status": "INVALID",
            "checks": {"evidence_dir": "MISSING"},
            "issues": issues,
        }

    # 1. Core metadata files
    scenario_data, sc_err = _load_json(evidence_dir / "scenario.json")
    if sc_err:
        _add_issue("missing_scenario_json", "error", f"scenario.json unreadable: {sc_err}", "scenario.json")
        checks["scenario_json"] = "MISSING"
    else:
        checks["scenario_json"] = "COMPLETE"

    run_meta, rm_err = _load_json(evidence_dir / "run_metadata.json")
    if rm_err:
        run_meta, rm_err = _load_json(evidence_dir / "run.json")
    if rm_err or not isinstance(run_meta, dict):
        _add_issue("missing_run_metadata", "error", f"run_metadata.json/run.json unreadable: {rm_err}", "run_metadata.json")
        checks["run_metadata"] = "MISSING"
        run_meta = {}
    else:
        checks["run_metadata"] = "COMPLETE"

    verdict = str(run_meta.get("verdict") or "UNKNOWN")
    session_mode = str(run_meta.get("session_mode") or (scenario_data or {}).get("execution", {}).get("session_mode", "qualification"))
    recording_level = str(run_meta.get("recording_level") or (scenario_data or {}).get("evidence", {}).get("recording_level", "standard"))
    provider_name = str((run_meta.get("provider_identity") or {}).get("interaction_provider") or (scenario_data or {}).get("execution", {}).get("provider", ""))

    # 2. Event stream integrity (timeline.jsonl)
    timeline_path = evidence_dir / "timeline.jsonl"
    events: List[Dict[str, Any]] = []
    if not timeline_path.is_file():
        _add_issue("missing_timeline", "error", "timeline.jsonl is missing", "timeline.jsonl")
        checks["event_stream"] = "MISSING"
    else:
        seen_ids: set[str] = set()
        last_seq = 0
        seq_ok = True
        raw_lines = [l for l in timeline_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        for idx, line in enumerate(raw_lines, 1):
            try:
                ev = json.loads(line)
            except Exception as exc:
                _add_issue("corrupt_timeline_line", "error", f"timeline.jsonl line {idx} invalid JSON: {exc}", "timeline.jsonl")
                seq_ok = False
                continue
            events.append(ev)
            ev_id = str(ev.get("event_id") or "")
            if ev_id in seen_ids:
                _add_issue("duplicate_event_id", "error", f"Duplicate event_id '{ev_id}' at line {idx}", "timeline.jsonl")
                seq_ok = False
            seen_ids.add(ev_id)
            seq = ev.get("seq")
            if not isinstance(seq, int) or seq != last_seq + 1:
                _add_issue("non_monotonic_sequence", "error", f"Expected seq={last_seq + 1}, got {seq!r} at line {idx}", "timeline.jsonl")
                seq_ok = False
            else:
                last_seq = seq
            # Verify evidence_ref if present
            ev_ref = ev.get("evidence_ref")
            if ev_ref:
                ref_path = Path(ev_ref)
                if not ref_path.is_absolute():
                    ref_path = evidence_dir / ev_ref
                if not ref_path.is_file():
                    _add_issue("broken_evidence_reference", "error", f"Event {ev_id} references missing file: {ev_ref}", ev_ref)
                    seq_ok = False
        event_types = [e.get("event_type") for e in events]
        if "RUN_STARTED" not in event_types:
            _add_issue("missing_run_started", "error", "timeline.jsonl missing RUN_STARTED event", "timeline.jsonl")
            seq_ok = False
        if "RUN_COMPLETED" not in event_types:
            _add_issue("interrupted_missing_run_completed", "error", "timeline.jsonl missing RUN_COMPLETED event (run interrupted)", "timeline.jsonl")
            seq_ok = False
            if verdict == "PASSED":
                _add_issue("false_green_interrupted_run", "error", "Interrupted run is erroneously marked PASSED", "run_metadata.json")
        checks["event_stream"] = "COMPLETE" if seq_ok and events else "INVALID"

    # 3. Step records & action/command/state-diff completeness
    steps_root = evidence_dir / "steps"
    step_dirs = sorted([p for p in steps_root.iterdir() if p.is_dir()]) if steps_root.is_dir() else []
    executed_step_count = int(run_meta.get("step_count") or 0)
    if executed_step_count > 0 and not step_dirs:
        _add_issue("missing_step_records", "error", f"Expected step directories for {executed_step_count} steps, found none", "steps/")
        checks["step_records"] = "MISSING"
    else:
        step_ok = True
        for sdir in step_dirs:
            act_file = sdir / "action.json"
            if not act_file.is_file():
                _add_issue("missing_action_json", "error", f"Missing action.json in {sdir.name}", f"steps/{sdir.name}/action.json")
                step_ok = False
                continue
            act_data, a_err = _load_json(act_file)
            if a_err or not isinstance(act_data, dict):
                _add_issue("invalid_action_json", "error", f"Invalid action.json in {sdir.name}: {a_err}", f"steps/{sdir.name}/action.json")
                step_ok = False
                continue
            intended = str(act_data.get("intended_action") or "")
            if intended in {"run_command", "type_text", "send_keys"} and not (sdir / "command.json").is_file():
                _add_issue("missing_command_record", "error", f"Missing command.json for {intended} in {sdir.name}", f"steps/{sdir.name}/command.json")
                step_ok = False
            if intended in {"observe_text", "observe_scrollback", "ocr_region", "observe_terminal", "read_terminal"} and str(act_data.get("verdict") or "").upper() == "PASSED" and not (sdir / "terminal_output.json").is_file():
                _add_issue("missing_terminal_output", "error", f"Missing terminal_output.json for {intended} in {sdir.name}", f"steps/{sdir.name}/terminal_output.json")
                step_ok = False
            if provider_name == "desktop" and recording_level in {"detailed", "diagnostic"} and intended in MATERIAL_GUI_ACTIONS:
                sd_file = sdir / "state_diff.json"
                if not sd_file.is_file():
                    _add_issue("missing_state_diff", "warning", f"Missing state_diff.json for GUI step {sdir.name}", f"steps/{sdir.name}/state_diff.json")
                else:
                    sd_data, sd_err = _load_json(sd_file)
                    if sd_err or not isinstance(sd_data, dict):
                        _add_issue("invalid_state_diff", "error", f"Invalid state_diff.json in {sdir.name}: {sd_err}", f"steps/{sdir.name}/state_diff.json")
                        step_ok = False
                    elif sd_data.get("classification") == "unexpected_target_disappearance" and str(act_data.get("verdict") or "").upper() == "PASSED":
                        _add_issue("unexpected_target_disappearance", "error", f"Target window disappeared unexpectedly during step {sdir.name}", f"steps/{sdir.name}/state_diff.json")
                        step_ok = False
        checks["step_records"] = "COMPLETE" if step_ok else "INVALID"

    # 4. Screenshot provenance & SHA-256 verification
    sp_path = evidence_dir / "screenshot_provenance.json"
    sp_data: List[Dict[str, Any]] = []
    if sp_path.is_file():
        loaded, sp_err = _load_json(sp_path)
        if sp_err or not isinstance(loaded, list):
            _add_issue("invalid_screenshot_provenance", "error", f"screenshot_provenance.json invalid: {sp_err}", "screenshot_provenance.json")
            checks["screenshots"] = "INVALID"
        else:
            sp_data = loaded
            shots_ok = True
            for shot in sp_data:
                raw_fp = str(shot.get("file_path") or "").replace("\\", "/")
                fpath = Path(str(shot.get("file_path") or ""))
                # Prefer evidence_dir-local copy when bundle has been relocated/copied
                remapped = None
                for anchor in ("/steps/", "/screenshots/"):
                    if anchor in raw_fp:
                        rel_part = raw_fp.split(anchor, 1)[1]
                        cand = evidence_dir / anchor.strip("/") / rel_part
                        if cand.exists() or not fpath.is_absolute():
                            remapped = cand
                            break
                if remapped is not None:
                    fpath = remapped
                elif not fpath.is_absolute():
                    fpath = evidence_dir / fpath
                if not fpath.is_file():
                    _add_issue("missing_screenshot_file", "error", f"Referenced screenshot missing: {fpath}", str(fpath))
                    shots_ok = False
                    continue
                actual_hash = sha256_file(fpath) or ""
                expected_hash = str(shot.get("sha256") or "")
                if expected_hash and actual_hash != expected_hash:
                    _add_issue("screenshot_hash_mismatch", "error", f"SHA-256 mismatch for {fpath.name}: expected {expected_hash}, got {actual_hash}", str(fpath))
                    shots_ok = False
                shot_scope = str(shot.get("capture_scope") or "target_window")
                if shot_scope not in SUPPORTED_CAPTURE_SCOPES:
                    _add_issue("invalid_screenshot_scope", "error", f"Unsupported capture_scope '{shot_scope}' for {fpath.name}", str(fpath))
                    shots_ok = False
                expected_run_id = str(run_meta.get("run_id") or "").strip()
                shot_run_id = str(shot.get("run_id") or "").strip()
                if expected_run_id and shot_run_id and shot_run_id != expected_run_id:
                    _add_issue("screenshot_run_id_mismatch", "error", f"Screenshot {fpath.name} attributed to run_id '{shot_run_id}' != '{expected_run_id}'", str(fpath))
                    shots_ok = False
                shot_val_status = str(shot.get("validity_status") or "valid")
                if shot_val_status != "valid":
                    _add_issue("screenshot_marked_invalid", "error", f"Screenshot {fpath.name} has validity_status='{shot_val_status}'", str(fpath))
                    shots_ok = False
                shot_occ = str(shot.get("occlusion_state") or "")
                shot_method = str(shot.get("capture_method") or "")
                if shot_occ in {"occluded", "partially_occluded"} and shot_method not in {"win32_print_window", "win32_print_window_region_crop", "webview2_cdp_page_screenshot"}:
                    _add_issue("screenshot_occluded", "error", f"Screenshot {fpath.name} captured via '{shot_method}' while {shot_occ}", str(fpath))
                    shots_ok = False
                shot_exe = str(shot.get("process_executable") or "").strip()
                tgt_exe_for_shot = str(run_meta.get("target_executable") or ((scenario_data or {}).get("target") or {}).get("executable") or "").strip()
                if shot_exe and tgt_exe_for_shot and Path(shot_exe).name.lower() != Path(tgt_exe_for_shot).name.lower():
                    _add_issue("screenshot_target_mismatch", "error", f"Screenshot {fpath.name} captured executable '{shot_exe}' != target '{tgt_exe_for_shot}'", str(fpath))
                    shots_ok = False
                expected_sha = str(((scenario_data or {}).get("target") or {}).get("executable_sha256") or "").strip().lower()
                shot_exe_sha = str(shot.get("target_executable_sha256") or "").strip().lower()
                id_block_for_shot = run_meta.get("executable_identity") if isinstance(run_meta.get("executable_identity"), dict) else {}
                allowed_shas = {expected_sha} if expected_sha else set()
                if (
                    expected_sha
                    and str(id_block_for_shot.get("launcher_sha256") or id_block_for_shot.get("launcher_executable_sha256") or "").strip().lower() == expected_sha
                    and id_block_for_shot.get("child_pids")
                ):
                    bound_child_sha = str(id_block_for_shot.get("actual_sha256") or "").strip().lower()
                    if bound_child_sha:
                        allowed_shas.add(bound_child_sha)
                if allowed_shas and shot_exe_sha and shot_exe_sha not in allowed_shas:
                    _add_issue("screenshot_executable_sha256_mismatch", "error", f"Screenshot {fpath.name} executable SHA-256 '{shot_exe_sha}' != expected '{expected_sha}'", str(fpath))
                    shots_ok = False
                from .visual_obs import validate_screenshot_file
                v_info = validate_screenshot_file(fpath)
                validity = str(v_info.get("status", "invalid"))
                val_err = v_info.get("error")
                actual_w = int(v_info.get("width", 0) or 0)
                actual_h = int(v_info.get("height", 0) or 0)
                visual_mandatory = bool(
                    ((scenario_data or {}).get("evidence") or {}).get("require_screenshots", False)
                    or any(
                        isinstance(a, dict) and str(a.get("type") or "") in {"screenshot_valid", "visual_change", "ocr_contains", "template_match", "visual_diff"}
                        for a in ((scenario_data or {}).get("assertions") or [])
                    )
                )
                hist_no_decoder = (shot.get("decoder_available") is False) or (shot.get("pixel_decoded") is False)
                if validity == "decoder_unavailable" or (hist_no_decoder and validity != "valid"):
                    if visual_mandatory:
                        _add_issue("screenshot_decoder_unavailable", "error", f"VISUAL_DECODER_UNAVAILABLE / VISUAL_EVIDENCE_NOT_VERIFIED for mandatory screenshot {fpath.name}: {val_err or 'pixel decoder unavailable'}", str(fpath))
                        shots_ok = False
                    else:
                        _add_issue("screenshot_decoder_unavailable_optional", "warning", f"VISUAL_EVIDENCE_NOT_VERIFIED (optional screenshot {fpath.name}): {val_err or 'pixel decoder unavailable'}", str(fpath))
                elif validity != "valid":
                    _add_issue(f"screenshot_png_{validity}", "error", f"Invalid PNG {fpath.name}: {val_err}", str(fpath))
                    shots_ok = False
                elif hist_no_decoder:
                    _add_issue("screenshot_historical_decoder_unavailable", "warning", f"Historical recorder metadata for {fpath.name} claimed valid without pixel decoding; independently decoded now", str(fpath))
                rec_w = int(shot.get("width") or 0)
                rec_h = int(shot.get("height") or 0)
                if rec_w > 0 and rec_h > 0 and actual_w > 0 and actual_h > 0 and (rec_w != actual_w or rec_h != actual_h):
                    _add_issue("screenshot_dimensions_mismatch", "error", f"Screenshot {fpath.name} recorded {rec_w}x{rec_h} != actual {actual_w}x{actual_h}", str(fpath))
                    shots_ok = False
                if session_mode == "qualification" and shot.get("pid") and shot.get("process_creation_time") is None:
                    _add_issue("screenshot_missing_process_creation_time", "warning", f"Screenshot {fpath.name} missing process_creation_time for pid={shot.get('pid')}", str(fpath))
            seen_hashes_by_step: Dict[str, str] = {}
            for shot in sp_data:
                sh = str(shot.get("sha256") or "").strip()
                sid = str(shot.get("step_id") or "").strip()
                if sh and sid and not shot.get("deduplicated_from"):
                    prev_sid = seen_hashes_by_step.get(sh)
                    if prev_sid and prev_sid != sid and str(shot.get("capture_stage") or "") == "explicit":
                        _add_issue("screenshot_stale_reuse", "error", f"Screenshot hash {sh[:12]} reused across steps '{prev_sid}' and '{sid}' without deduplicated_from", "screenshot_provenance.json")
                        shots_ok = False
                    else:
                        seen_hashes_by_step[sh] = sid
            checks["screenshots"] = "COMPLETE" if shots_ok else "INVALID"
    else:
        checks["screenshots"] = "NOT_APPLICABLE" if provider_name != "desktop" else "MISSING"

    ev_cfg = (scenario_data or {}).get("evidence") or {}
    require_shots = bool(ev_cfg.get("require_screenshots", False))
    req_scope = str(ev_cfg.get("required_screenshot_scope") or "target_window")
    valid_shots = [s for s in sp_data if s.get("validity_status") == "valid"]
    if require_shots:
        if len(valid_shots) == 0:
            _add_issue("missing_required_screenshots", "error", "Scenario requires screenshots but zero valid screenshots were recorded", "screenshot_provenance.json")
            checks["screenshots"] = "MISSING"
        elif req_scope != "any" and not any(str(s.get("capture_scope") or "target_window") == req_scope for s in valid_shots):
            _add_issue(
                "missing_required_screenshot_scope",
                "error",
                f"Scenario requires screenshot scope '{req_scope}' but only scopes {sorted({str(s.get('capture_scope') or 'target_window') for s in valid_shots})} were captured",
                "screenshot_provenance.json",
            )
            checks["screenshots"] = "INVALID"

    # 5. Assertions & final verdict consistency
    assertions_path = evidence_dir / "assertions.json"
    if not assertions_path.is_file():
        assertions_path = evidence_dir / "assertion_trace.json"
    assertions_data, as_err = _load_json(assertions_path)
    if as_err or not isinstance(assertions_data, list):
        _add_issue("missing_assertions_record", "error", f"assertions.json unreadable: {as_err}", "assertions.json")
        checks["assertions"] = "MISSING"
        assertions_data = []
    else:
        checks["assertions"] = "COMPLETE"

    meaningful = [a for a in assertions_data if a.get("meaningful", True)]
    passed_meaningful = [a for a in meaningful if a.get("verdict") == "PASSED"]
    failed_any = [a for a in assertions_data if a.get("verdict") in {"FAILED", "ERROR"}]

    if verdict == "PASSED":
        if session_mode == "observation_only":
            _add_issue("false_green_observation_only", "error", "observation_only run cannot have verdict PASSED", "run_metadata.json")
        if len(passed_meaningful) == 0:
            _add_issue("false_green_no_meaningful_assertions", "error", "Run marked PASSED with zero passed meaningful assertions", "assertions.json")
        if failed_any:
            _add_issue("false_green_with_failed_assertions", "error", "Run marked PASSED despite failed/error assertions", "assertions.json")
        crash_events_path = evidence_dir / "crash_events.json"
        if crash_events_path.is_file():
            ce_data, ce_err = _load_json(crash_events_path)
            if not ce_err and isinstance(ce_data, list) and len(ce_data) > 0:
                _add_issue("false_green_with_crash_events", "error", f"Run marked PASSED despite {len(ce_data)} recorded target/child crash or error dialog event(s)", "crash_events.json")

    # 6. Process observations
    po_path = evidence_dir / "process_observations.json"
    if po_path.is_file():
        _, po_err = _load_json(po_path)
        checks["process_observations"] = "COMPLETE" if not po_err else "INVALID"
        if po_err:
            _add_issue("invalid_process_observations", "error", f"process_observations.json invalid: {po_err}", "process_observations.json")
    else:
        checks["process_observations"] = "MISSING"
        _add_issue("missing_process_observations", "warning", "process_observations.json is missing", "process_observations.json")

    # 6b. Input containment provenance & canonical action-record verification (fail-closed)
    # Inspects the actual FlightRecorder formats (action_trace.json and steps/<step>/action.json)
    # as well as legacy steps.json, deriving mandatory provenance requirements from the approved
    # scenario and provider contract rather than optional backend markers alone.
    _MUTATING_INPUT_ACTIONS = frozenset({
        "type_text", "send_keys", "click", "scroll", "select",
        "move_pointer", "right_click", "double_click", "mouse_down",
        "mouse_up", "drag", "hover", "enter_text", "select_option",
        "activate_control",
    })
    _DESKTOP_PROVIDERS = frozenset({"desktop", "windows_desktop", "windows_uia", "uia", "win32", "webview2_cdp"})

    # Derive scenario & provider contract context
    _scenario_obj, _scenario_err = _load_json(evidence_dir / "scenario.json") if (evidence_dir / "scenario.json").is_file() else (None, None)
    _prov_obj, _prov_err = _load_json(evidence_dir / "provider_identity.json") if (evidence_dir / "provider_identity.json").is_file() else (None, None)
    _timeline_obj, _timeline_err = _load_json(evidence_dir / "timeline.json") if (evidence_dir / "timeline.json").is_file() else (None, None)
    _summary_obj, _summary_err = _load_json(evidence_dir / "summary.json") if (evidence_dir / "summary.json").is_file() else (None, None)

    # F05-UTAVO-01: Authoritative desktop provider detection across provider_identity.json,
    # run_metadata.json, and scenario.json (missing provider_identity.json must NEVER disable checks)
    _prov_file_desktop = False
    if isinstance(_prov_obj, dict):
        for _k in ("interaction_provider", "provider_name", "execution_backend", "backend"):
            if str(_prov_obj.get(_k, "")).lower() in _DESKTOP_PROVIDERS:
                _prov_file_desktop = True
                break
    _meta_desktop = False
    if isinstance(run_meta, dict):
        _rm_pi = run_meta.get("provider_identity") if isinstance(run_meta.get("provider_identity"), dict) else {}
        for _cand in (
            _rm_pi.get("interaction_provider"),
            _rm_pi.get("provider_name"),
            _rm_pi.get("execution_backend"),
            _rm_pi.get("backend"),
            run_meta.get("provider"),
            run_meta.get("backend"),
        ):
            if str(_cand or "").lower() in _DESKTOP_PROVIDERS:
                _meta_desktop = True
                break
    _scen_desktop = False
    if isinstance(_scenario_obj, dict):
        _sc_exec = _scenario_obj.get("execution") if isinstance(_scenario_obj.get("execution"), dict) else {}
        if str(_sc_exec.get("provider", "")).lower() in _DESKTOP_PROVIDERS:
            _scen_desktop = True
    _is_desktop_provider = _prov_file_desktop or _meta_desktop or _scen_desktop
    _has_rm_prov = isinstance(run_meta, dict) and isinstance(run_meta.get("provider_identity"), dict) and bool(run_meta.get("provider_identity"))
    if _scen_desktop and _prov_obj is None and not _has_rm_prov and (evidence_dir / "run_metadata.json").is_file():
        _add_issue(
            "missing_provider_identity",
            "error",
            "Desktop run is missing provider_identity in both provider_identity.json and run_metadata.json (fail-closed: desktop provenance checks remain enforced)",
            "provider_identity.json",
        )
    elif (_meta_desktop or _scen_desktop) and isinstance(_prov_obj, dict) and not _prov_file_desktop:
        _add_issue(
            "conflicting_provider_identity",
            "error",
            "provider_identity.json conflicts with desktop provider declared in run_metadata.json/scenario.json",
            "provider_identity.json",
        )

    def _parse_iso_dt(val: Any) -> Optional[datetime]:
        if not isinstance(val, str) or not val.strip():
            return None
        try:
            return datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
        except Exception:
            return None

    def _finite_number(val: Any) -> Optional[float]:
        if isinstance(val, bool) or val is None:
            return None
        try:
            f = float(val)
            return f if math.isfinite(f) else None
        except Exception:
            return None

    def _safe_pos_int(val: Any) -> Optional[int]:
        if isinstance(val, bool) or val is None:
            return None
        if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
            return None
        try:
            iv = int(val)
            return iv if iv > 0 else None
        except Exception:
            return None

    _run_start_dt = _parse_iso_dt((run_meta or {}).get("started_at")) if isinstance(run_meta, dict) else None
    _run_end_dt = _parse_iso_dt((run_meta or {}).get("finished_at")) if isinstance(run_meta, dict) else None

    _expected_run_id = None
    for _src_obj in (_summary_obj, _timeline_obj):
        if isinstance(_src_obj, dict) and _src_obj.get("run_id"):
            _expected_run_id = str(_src_obj["run_id"])
            break

    if isinstance(_summary_obj, dict) and isinstance(_timeline_obj, dict):
        if _summary_obj.get("run_id") and _timeline_obj.get("run_id") and str(_summary_obj["run_id"]) != str(_timeline_obj["run_id"]):
            _add_issue(
                "mismatched_run_identity",
                "error",
                f"summary.json run_id ({_summary_obj['run_id']}) != timeline.json run_id ({_timeline_obj['run_id']})",
                "timeline.json",
            )
    if isinstance(_scenario_obj, dict) and isinstance(_summary_obj, dict):
        sc_rev = _scenario_obj.get("revision") or _scenario_obj.get("scenario_hash")
        sum_rev = _summary_obj.get("scenario_revision") or _summary_obj.get("scenario_hash")
        if sc_rev and sum_rev and str(sc_rev) != str(sum_rev):
            _add_issue(
                "mismatched_scenario_revision",
                "error",
                f"scenario revision/hash ({sc_rev}) != summary.json ({sum_rev})",
                "scenario.json",
            )

    _scenario_step_actions: Dict[str, str] = {}
    if isinstance(_scenario_obj, dict) and isinstance(_scenario_obj.get("steps"), list):
        for _sc_st in _scenario_obj["steps"]:
            if isinstance(_sc_st, dict) and _sc_st.get("step_id"):
                _scenario_step_actions[str(_sc_st["step_id"])] = str(_sc_st.get("action", "")).lower()

    def _audit_action_record(st: Dict[str, Any], source_rel: str) -> None:
        st_id = str(st.get("step_id") or "")
        st_action = str(st.get("action") or st.get("intended_action") or _scenario_step_actions.get(st_id, "")).lower()
        st_verdict = str(st.get("verdict") or st.get("status") or "").upper()
        st_run_id = st.get("run_id")
        if _expected_run_id and st_run_id and str(st_run_id) != _expected_run_id:
            _add_issue(
                "mismatched_run_identity",
                "error",
                f"Step {st_id} in {source_rel} belongs to run_id={st_run_id}, expected {_expected_run_id}",
                source_rel,
            )
        obs = st.get("observation") if isinstance(st.get("observation"), dict) else st.get("observed_response")
        if not isinstance(obs, dict):
            obs = {}
        prov = obs.get("input_dispatch_provenance")
        if prov is None and isinstance(st.get("input_dispatch_provenance"), dict):
            prov = st.get("input_dispatch_provenance")
        obs_backend = str(obs.get("backend", "")).lower()
        requires_prov = bool(
            st_action in _MUTATING_INPUT_ACTIONS
            and st_verdict == "PASSED"
            and (
                bool(st.get("require_input_provenance"))
                or obs_backend in {"uia", "win32", "webview2_cdp"}
                or _is_desktop_provider
            )
        )
        if prov is None:
            if requires_prov:
                _add_issue(
                    "missing_input_dispatch_provenance",
                    "error",
                    f"Step {st_id} ({st_action}) marked PASSED without mandatory input_dispatch_provenance",
                    source_rel,
                )
            return
        if not isinstance(prov, dict):
            _add_issue(
                "malformed_input_dispatch_provenance",
                "error",
                f"Step {st_id} has malformed input_dispatch_provenance (expected object)",
                source_rel,
            )
            return
        auth_t = prov.get("authorized_target")
        act_t = prov.get("actual_dispatch_target")
        if not isinstance(auth_t, dict):
            _add_issue("malformed_input_dispatch_provenance", "error", f"Step {st_id} missing authorized_target object", source_rel)
            return
        allowed_pids = set()
        _raw_allowed = auth_t.get("allowed_pids")
        if _raw_allowed is not None and not isinstance(_raw_allowed, list):
            _add_issue("malformed_input_dispatch_provenance", "error", f"Step {st_id} authorized_target.allowed_pids must be a list", source_rel)
        else:
            for _p in (_raw_allowed or []):
                _pi = _safe_pos_int(_p)
                if _pi is None:
                    _add_issue("invalid_process_id", "error", f"Step {st_id} has invalid PID {_p!r} in authorized_target.allowed_pids", source_rel)
                else:
                    allowed_pids.add(_pi)
        _auth_pid_raw = auth_t.get("pid")
        _auth_pid_int: Optional[int] = None
        if _auth_pid_raw is not None:
            _auth_pid_int = _safe_pos_int(_auth_pid_raw)
            if _auth_pid_int is None:
                _add_issue("invalid_process_id", "error", f"Step {st_id} has invalid authorized_target.pid ({_auth_pid_raw!r})", source_rel)
            else:
                allowed_pids.add(_auth_pid_int)
        auth_hwnd_raw = auth_t.get("hwnd")
        auth_hwnd = _safe_pos_int(auth_hwnd_raw) if auth_hwnd_raw is not None else None
        if auth_hwnd_raw is not None and auth_hwnd is None:
            _add_issue("invalid_window_handle", "error", f"Step {st_id} has invalid authorized_target.hwnd ({auth_hwnd_raw!r})", source_rel)
        act_pid_raw = act_t.get("pid") if isinstance(act_t, dict) else None
        act_pid = _safe_pos_int(act_pid_raw) if act_pid_raw is not None else None
        if act_pid_raw is not None and act_pid is None:
            _add_issue("invalid_process_id", "error", f"Step {st_id} has invalid actual_dispatch_target.pid ({act_pid_raw!r})", source_rel)
        act_hwnd_raw = act_t.get("hwnd") if isinstance(act_t, dict) else None
        act_hwnd = _safe_pos_int(act_hwnd_raw) if act_hwnd_raw is not None else None
        if act_hwnd_raw is not None and act_hwnd is None:
            _add_issue("invalid_window_handle", "error", f"Step {st_id} has invalid actual_dispatch_target.hwnd ({act_hwnd_raw!r})", source_rel)
        # U-R10-04: Parse timestamps strictly via ISO-8601 (never lexicographic string comparison)
        d_ts = prov.get("dispatch_timestamp_utc")
        c_ts = prov.get("completion_timestamp_utc")
        d_dt = _parse_iso_ts(d_ts) if d_ts is not None else None
        c_dt = _parse_iso_ts(c_ts) if c_ts is not None else None
        if d_ts is not None and d_dt is None:
            _add_issue("invalid_provenance_timestamps", "error", f"Step {st_id} has malformed dispatch_timestamp_utc ({d_ts!r})", source_rel)
        if c_ts is not None and c_dt is None:
            _add_issue("invalid_provenance_timestamps", "error", f"Step {st_id} has malformed completion_timestamp_utc ({c_ts!r})", source_rel)
        if d_dt is not None and c_dt is not None and c_dt < d_dt:
            _add_issue(
                "invalid_provenance_timestamps",
                "error",
                f"Step {st_id} has completion_timestamp_utc ({c_ts}) before dispatch_timestamp_utc ({d_ts})",
                source_rel,
            )
        st_ts = st.get("timestamp_utc")
        if st_ts is not None and _parse_iso_ts(st_ts) is None:
            _add_issue("invalid_action_timestamp", "error", f"Step {st_id} has malformed timestamp_utc ({st_ts!r})", source_rel)

        # U-R10-05: Cross-check action authority against run-level executable_identity (prevent self-defined authorization)
        _run_exec_id = (run_meta.get("executable_identity") or run_meta.get("target_execution_identity") or {}) if isinstance(run_meta, dict) else {}
        _run_auth_pids = set()
        for _k in ("launched_pid", "launcher_pid", "pid"):
            _rpi = _safe_pos_int(_run_exec_id.get(_k))
            if _rpi is not None:
                _run_auth_pids.add(_rpi)
        for _cp in (_run_exec_id.get("child_pids") or []):
            _cpi = _safe_pos_int(_cp)
            if _cpi is not None:
                _run_auth_pids.add(_cpi)
        _run_auth_ct_raw = _run_exec_id.get("creation_time")
        if _run_auth_ct_raw is None:
            _run_auth_ct_raw = _run_exec_id.get("process_creation_time")
        _run_auth_ct_num = _finite_number(_run_auth_ct_raw) if _run_auth_ct_raw is not None else None
        if _run_auth_ct_raw is not None and _run_auth_ct_num is None:
            _add_issue("invalid_process_creation_time", "error", f"run_metadata target_execution_identity has invalid creation_time ({_run_auth_ct_raw!r})", "run_metadata.json")

        if st_verdict == "PASSED":
            if requires_prov and (d_dt is None or c_dt is None):
                _add_issue(
                    "missing_provenance_timestamps",
                    "error",
                    f"Step {st_id} marked PASSED without valid dispatch_timestamp_utc/completion_timestamp_utc",
                    source_rel,
                )
            # U-R10-03: Reject UNKNOWN / non-VERIFIED mandatory provenance on PASSED mutating step
            if requires_prov and str(prov.get("provenance_status", "")).upper() != "VERIFIED":
                _add_issue(
                    "unverified_dispatch_provenance",
                    "error",
                    f"Step {st_id} marked PASSED with non-VERIFIED provenance_status={prov.get('provenance_status')!r}",
                    source_rel,
                )
            if auth_t.get("pid") and auth_t.get("creation_time") is None:
                _add_issue(
                    "missing_process_creation_identity",
                    "error",
                    f"Step {st_id} marked PASSED without authorized_target.creation_time",
                    source_rel,
                )
            # U02: Mandatory desktop process-instance identity (NEVER accept HWND alone without valid positive PID!)
            if requires_prov and (not isinstance(act_t, dict) or act_pid is None):
                _add_issue(
                    "missing_actual_dispatch_target",
                    "error",
                    f"Step {st_id} marked PASSED without valid actual_dispatch_target.pid (HWND alone is insufficient)",
                    source_rel,
                )
            if requires_prov and _is_desktop_provider and isinstance(act_t, dict) and auth_hwnd is not None and act_hwnd is None:
                _add_issue(
                    "missing_actual_dispatch_hwnd",
                    "error",
                    f"Step {st_id} marked PASSED without valid actual_dispatch_target.hwnd",
                    source_rel,
                )
            # U02 + U03: Enforce finite non-bool creation_time equality AND cross-check against independent run-level authority
            if requires_prov and isinstance(act_t, dict):
                _auth_ct_raw = auth_t.get("creation_time")
                _act_ct = act_t.get("creation_time")
                _auth_ct_num = _finite_number(_auth_ct_raw) if _auth_ct_raw is not None else None
                _act_ct_num = _finite_number(_act_ct) if _act_ct is not None else None
                if _auth_ct_raw is not None and _auth_ct_num is None:
                    _add_issue(
                        "invalid_process_creation_time",
                        "error",
                        f"Step {st_id} has non-finite or invalid authorized_target.creation_time ({_auth_ct_raw!r})",
                        source_rel,
                    )
                if _act_ct is not None and _act_ct_num is None:
                    _add_issue(
                        "invalid_process_creation_time",
                        "error",
                        f"Step {st_id} has non-finite or invalid actual_dispatch_target.creation_time ({_act_ct!r})",
                        source_rel,
                    )
                elif _auth_ct_num is not None and _act_ct is None:
                    _add_issue(
                        "missing_actual_creation_time",
                        "error",
                        f"Step {st_id} marked PASSED without actual_dispatch_target.creation_time",
                        source_rel,
                    )
                elif _auth_ct_num is not None and _act_ct_num is not None and abs(_act_ct_num - _auth_ct_num) > 1.0:
                    _add_issue(
                        "process_creation_time_mismatch",
                        "error",
                        f"Step {st_id} actual_dispatch_target.creation_time ({_act_ct}) != authorized_target.creation_time ({_auth_ct_raw})",
                        source_rel,
                    )
                if _run_auth_ct_num is not None:
                    if _act_ct_num is None or abs(_act_ct_num - _run_auth_ct_num) > 1.0:
                        _add_issue(
                            "independent_process_authority_mismatch",
                            "error",
                            f"Step {st_id} actual_dispatch_target.creation_time ({_act_ct!r}) contradicts independent run launch creation_time ({_run_auth_ct_num})",
                            source_rel,
                        )
                    if _auth_ct_num is not None and abs(_auth_ct_num - _run_auth_ct_num) > 1.0:
                        _add_issue(
                            "independent_process_authority_mismatch",
                            "error",
                            f"Step {st_id} authorized_target.creation_time ({_auth_ct_raw!r}) contradicts independent run launch creation_time ({_run_auth_ct_num})",
                            source_rel,
                        )
            # U01: Validate canonical Flight Recorder timestamps (dispatch_timestamp_utc, completion_timestamp_utc) inside run [started_at, finished_at]
            for _ts_field, _ts_raw in (
                ("dispatch_timestamp_utc", prov.get("dispatch_timestamp_utc") or prov.get("dispatch_timestamp")),
                ("completion_timestamp_utc", prov.get("completion_timestamp_utc")),
            ):
                if _ts_raw is not None:
                    _ts_dt = _parse_iso_dt(_ts_raw)
                    if _ts_dt is None:
                        _add_issue(
                            "invalid_dispatch_timestamp",
                            "error",
                            f"Step {st_id} has unparseable {_ts_field} ({_ts_raw!r})",
                            source_rel,
                        )
                    elif _run_start_dt is not None and _run_end_dt is not None:
                        _skew = timedelta(seconds=2)
                        if _ts_dt < (_run_start_dt - _skew) or _ts_dt > (_run_end_dt + _skew):
                            _add_issue(
                                "dispatch_outside_run_interval",
                                "error",
                                f"Step {st_id} {_ts_field} ({_ts_raw}) falls outside run interval [{run_meta.get('started_at')}, {run_meta.get('finished_at')}]",
                                source_rel,
                            )
            if prov.get("shortcut_authority") == "UNAUTHORIZED_GLOBAL_ACTION":
                _add_issue(
                    "unauthorized_global_shortcut_passed",
                    "error",
                    f"Step {st_id} marked PASSED despite UNAUTHORIZED_GLOBAL_ACTION",
                    source_rel,
                )
            if allowed_pids and act_pid is not None and act_pid not in allowed_pids:
                _add_issue(
                    "unauthorized_dispatch_target",
                    "error",
                    f"Step {st_id} marked PASSED despite actual_dispatch_target pid={act_pid} not in authorized_pids={sorted(allowed_pids)}",
                    source_rel,
                )
            if _run_auth_pids and act_pid is not None and act_pid not in _run_auth_pids:
                _add_issue(
                    "self_defined_authorization_rejected",
                    "error",
                    f"Step {st_id} actual_dispatch_target pid={act_pid} is not in authoritative run launched lineage {sorted(_run_auth_pids)}",
                    source_rel,
                )
            if _run_auth_pids and _auth_pid_int is not None and _auth_pid_int not in _run_auth_pids:
                _add_issue(
                    "self_defined_authorization_rejected",
                    "error",
                    f"Step {st_id} authorized_target pid={_auth_pid_int} contradicts authoritative run launched lineage {sorted(_run_auth_pids)}",
                    source_rel,
                )
            if act_t is not None and not isinstance(act_t, dict):
                _add_issue(
                    "malformed_actual_dispatch_target",
                    "error",
                    f"Step {st_id} marked PASSED with non-mapping actual_dispatch_target ({type(act_t).__name__})",
                    source_rel,
                )
            if isinstance(act_t, dict):
                _root_hwnd_raw = act_t.get("root_hwnd")
                _root_hwnd_int = None
                try:
                    if _root_hwnd_raw is not None and not isinstance(_root_hwnd_raw, bool) and int(_root_hwnd_raw) > 0:
                        _root_hwnd_int = int(_root_hwnd_raw)
                except (TypeError, ValueError):
                    _root_hwnd_int = None
                _anc_raw = act_t.get("ancestor_hwnds")
                _anc_ints = set()
                if isinstance(_anc_raw, list):
                    for _ah in _anc_raw:
                        try:
                            if not isinstance(_ah, bool) and int(_ah) > 0:
                                _anc_ints.add(int(_ah))
                        except (TypeError, ValueError):
                            pass
                _ctrl_hwnd_raw = act_t.get("control_hwnd")
                _disp_ch = str(act_t.get("dispatch_channel") or "")
                _is_windowless = act_t.get("windowless_element") is True
                if _ctrl_hwnd_raw is not None:
                    try:
                        _ctrl_hwnd_ok = (not isinstance(_ctrl_hwnd_raw, bool)) and int(_ctrl_hwnd_raw) > 0 and (int(_ctrl_hwnd_raw) == int(act_hwnd))
                    except (TypeError, ValueError):
                        _ctrl_hwnd_ok = False
                else:
                    _ctrl_hwnd_ok = (_disp_ch == "uia_pattern" and _is_windowless)
                _root_anc_consistent = True
                if _root_hwnd_int is not None:
                    if _anc_ints:
                        if _root_hwnd_int not in _anc_ints:
                            _root_anc_consistent = False
                    elif _ctrl_hwnd_raw is not None:
                        _root_anc_consistent = False
                has_verified_hwnd_lineage = (
                    auth_hwnd is not None
                    and _ctrl_hwnd_ok
                    and _root_anc_consistent
                    and (
                        (_root_hwnd_int is not None and _root_hwnd_int == int(auth_hwnd))
                        or (int(auth_hwnd) in _anc_ints)
                    )
                )
                is_uia_child_control = (
                    str(act_t.get("identity_source") or "") == "uia_element_identity"
                    and str(act_t.get("dispatch_channel") or "") in {"uia_pattern", "win32_message"}
                    and has_verified_hwnd_lineage
                )
            else:
                has_verified_hwnd_lineage = False
                is_uia_child_control = False
            if auth_hwnd is not None and act_hwnd is not None and auth_hwnd != act_hwnd and not is_uia_child_control:
                _add_issue(
                    "unauthorized_dispatch_hwnd",
                    "error",
                    f"Step {st_id} marked PASSED despite actual_dispatch_target hwnd={act_hwnd} != authorized hwnd={auth_hwnd}",
                    source_rel,
                )
            if prov.get("focus_loss_event"):
                _add_issue(
                    "passed_despite_focus_loss",
                    "error",
                    f"Step {st_id} marked PASSED despite recorded focus_loss_event=true",
                    source_rel,
                )
            if str(prov.get("cancellation_state", "")).upper() == "CANCELLED":
                _add_issue(
                    "passed_despite_cancellation",
                    "error",
                    f"Step {st_id} marked PASSED despite cancellation_state=CANCELLED",
                    source_rel,
                )

    _seen_step_signatures: Dict[str, Tuple[str, Optional[int], Optional[int], bool, str]] = {}

    def _record_and_audit(st: Dict[str, Any], source_rel: str) -> None:
        _audit_action_record(st, source_rel)
        st_id = str(st.get("step_id") or "")
        if not st_id:
            return
        obs = st.get("observation") if isinstance(st.get("observation"), dict) else (st.get("observed_response") if isinstance(st.get("observed_response"), dict) else {})
        prov = obs.get("input_dispatch_provenance") if isinstance(obs.get("input_dispatch_provenance"), dict) else (
            st.get("input_dispatch_provenance") if isinstance(st.get("input_dispatch_provenance"), dict) else {}
        )
        act_t = prov.get("actual_dispatch_target") if isinstance(prov.get("actual_dispatch_target"), dict) else {}
        sig = (
            str(st.get("verdict") or st.get("status") or "").upper(),
            int(act_t["pid"]) if act_t.get("pid") is not None else None,
            int(act_t["hwnd"]) if act_t.get("hwnd") is not None else None,
            bool(prov.get("focus_loss_event")),
            source_rel,
        )
        if st_id in _seen_step_signatures:
            prev = _seen_step_signatures[st_id]
            if prev[:4] != sig[:4]:
                _add_issue(
                    "contradictory_action_records",
                    "error",
                    f"Contradictory records for step {st_id} between {prev[4]} ({prev[:4]}) and {source_rel} ({sig[:4]})",
                    source_rel,
                )
        else:
            _seen_step_signatures[st_id] = sig

    # 6b-i. Canonical action_trace.json
    at_path = evidence_dir / "action_trace.json"
    if at_path.is_file():
        at_data, at_err = _load_json(at_path)
        if at_err:
            _add_issue("invalid_action_trace", "error", f"action_trace.json invalid: {at_err}", "action_trace.json")
        else:
            at_items = at_data if isinstance(at_data, list) else (at_data.get("steps") or at_data.get("actions") or [] if isinstance(at_data, dict) else [])
            for st in at_items:
                if isinstance(st, dict):
                    _record_and_audit(st, "action_trace.json")

    # 6b-ii. Canonical per-step steps/<step>/action.json
    steps_dir = evidence_dir / "steps"
    if steps_dir.is_dir():
        for action_file in sorted(steps_dir.glob("*/action.json")):
            rel_name = action_file.relative_to(evidence_dir).as_posix()
            sa_data, sa_err = _load_json(action_file)
            if sa_err:
                _add_issue("invalid_step_action_json", "error", f"{rel_name} invalid: {sa_err}", rel_name)
            elif isinstance(sa_data, dict):
                _record_and_audit(sa_data, rel_name)

    # 6b-iii. Legacy steps.json compatibility
    steps_path = evidence_dir / "steps.json"
    if steps_path.is_file():
        st_data, st_err = _load_json(steps_path)
        if st_err:
            _add_issue("invalid_steps_json", "error", f"steps.json invalid: {st_err}", "steps.json")
        elif isinstance(st_data, list):
            for st in st_data:
                if isinstance(st, dict):
                    _record_and_audit(st, "steps.json")

    # 7. Cleanup receipt
    cr_path = evidence_dir / "cleanup_receipt.json"
    if not cr_path.is_file():
        _add_issue("missing_cleanup_receipt", "error", "cleanup_receipt.json is missing", "cleanup_receipt.json")
        checks["cleanup_receipt"] = "MISSING"
    else:
        cr_data, cr_err = _load_json(cr_path)
        if cr_err or not isinstance(cr_data, dict):
            _add_issue("invalid_cleanup_receipt", "error", f"cleanup_receipt.json invalid: {cr_err}", "cleanup_receipt.json")
            checks["cleanup_receipt"] = "INVALID"
        else:
            checks["cleanup_receipt"] = "COMPLETE"
            if verdict == "PASSED" and not cr_data.get("succeeded", False):
                _add_issue("false_green_cleanup_failed", "error", "Run marked PASSED despite cleanup_receipt.succeeded=false", "cleanup_receipt.json")

    # 7b. Authoritative target executable identity verification
    id_block = run_meta.get("executable_identity") if isinstance(run_meta.get("executable_identity"), dict) else {}
    target_exe = str(
        id_block.get("expected_executable")
        or run_meta.get("target_executable")
        or ((scenario_data or {}).get("target") or {}).get("executable")
        or ""
    ).strip()

    # Collect all candidate actual-hash fields (canonical + legacy) and detect conflicts
    actual_candidates: Dict[str, str] = {}
    for k, v in (
        ("executable_identity.actual_sha256", id_block.get("actual_sha256")),
        ("actual_executable_sha256", run_meta.get("actual_executable_sha256")),
        ("target_executable_sha256", run_meta.get("target_executable_sha256")),
        ("target.executable_sha256", (run_meta.get("target") or {}).get("executable_sha256") if isinstance(run_meta.get("target"), dict) else None),
        ("executable_sha256", run_meta.get("executable_sha256")),
    ):
        s = str(v or "").strip()
        if s:
            actual_candidates[k] = s

    expected_candidates: Dict[str, str] = {}
    for k, v in (
        ("scenario.target.executable_sha256", ((scenario_data or {}).get("target") or {}).get("executable_sha256")),
        ("executable_identity.expected_sha256", id_block.get("expected_sha256")),
        ("expected_executable_sha256", run_meta.get("expected_executable_sha256")),
    ):
        s = str(v or "").strip()
        if s:
            expected_candidates[k] = s

    id_ok = True
    if len({v.lower() for v in actual_candidates.values()}) > 1:
        _add_issue("conflicting_executable_identity", "error", f"Conflicting actual executable SHA-256 fields in run_metadata.json: {actual_candidates}", "run_metadata.json")
        checks["target_identity"] = "INVALID"
        id_ok = False
    if len({v.lower() for v in expected_candidates.values()}) > 1:
        _add_issue("conflicting_expected_identity", "error", f"Conflicting expected executable SHA-256 fields: {expected_candidates}", "run_metadata.json")
        checks["target_identity"] = "INVALID"
        id_ok = False

    meta_sha = next(iter(actual_candidates.values()), "")
    sc_sha = next(iter(expected_candidates.values()), "")
    launcher_sha = str(id_block.get("launcher_sha256") or "").strip()

    if sc_sha and not is_valid_sha256(sc_sha):
        _add_issue("malformed_expected_executable_sha256", "error", f"Expected executable_sha256 is not a valid 64-char hex digest: {sc_sha!r}", "scenario.json")
        checks["target_identity"] = "INVALID"
        id_ok = False
    if meta_sha and not is_valid_sha256(meta_sha):
        _add_issue("malformed_actual_executable_sha256", "error", f"Actual executable_sha256 is not a valid 64-char hex digest: {meta_sha!r}", "run_metadata.json")
        checks["target_identity"] = "INVALID"
        id_ok = False

    if target_exe:
        if session_mode == "qualification":
            if not sc_sha:
                _add_issue("missing_expected_executable_identity", "error", "Qualification run targeting an executable is missing pinned expected executable_sha256", "scenario.json")
                checks["target_identity"] = "INCOMPLETE"
                id_ok = False
            if not meta_sha:
                _add_issue("missing_actual_executable_identity", "error", "Qualification run targeting an executable is missing recorded actual executable_sha256", "run_metadata.json")
                checks["target_identity"] = "INCOMPLETE"
                id_ok = False
        elif not sc_sha:
            checks["target_identity"] = "OBSERVATION_UNPINNED"

    if meta_sha and sc_sha and meta_sha.lower() != sc_sha.lower():
        # Valid launcher/child relationship: launcher matched pinned hash and child process was explicitly recorded
        valid_launcher_child = bool(launcher_sha and launcher_sha.lower() == sc_sha.lower() and id_block.get("child_pids"))
        if not valid_launcher_child:
            _add_issue("target_identity_mismatch", "error", f"Actual executable_sha256 ({meta_sha[:12]}) != expected ({sc_sha[:12]})", "run_metadata.json")
            checks["target_identity"] = "INVALID"
            id_ok = False
            if verdict == "PASSED":
                _add_issue("false_green_identity_mismatch", "error", "Run marked PASSED despite executable identity mismatch", "run_metadata.json")

    for sdir in step_dirs:
        act_f = sdir / "action.json"
        if act_f.is_file():
            ad, _ = _load_json(act_f)
            if isinstance(ad, dict) and ad.get("intended_action") == "launch_application":
                obs = ad.get("observed_response") or {}
                obs_sha = str(obs.get("executable_sha256") or "").strip()
                obs_launcher_sha = str(obs.get("launcher_executable_sha256") or "").strip()
                if obs_sha and meta_sha and obs_sha.lower() != meta_sha.lower():
                    _add_issue("target_identity_mismatch", "error", f"run_metadata executable_sha256 ({meta_sha[:12]}) != launch observed ({obs_sha[:12]})", "run_metadata.json")
                    checks["target_identity"] = "INVALID"
                    id_ok = False
                if obs_sha and sc_sha and obs_sha.lower() != sc_sha.lower():
                    valid_lc = bool(obs_launcher_sha and obs_launcher_sha.lower() == sc_sha.lower() and obs.get("child_pids"))
                    if not valid_lc:
                        _add_issue("target_identity_mismatch", "error", f"Launch observed executable_sha256 ({obs_sha[:12]}) != expected ({sc_sha[:12]})", f"steps/{sdir.name}/action.json")
                        checks["target_identity"] = "INVALID"
                        id_ok = False
                        if verdict == "PASSED":
                            _add_issue("false_green_identity_mismatch", "error", "Run marked PASSED despite launch executable identity mismatch", f"steps/{sdir.name}/action.json")

    if id_ok and "target_identity" not in checks:
        checks["target_identity"] = "COMPLETE" if target_exe else "NOT_APPLICABLE"
    for ev in events:
        if ev.get("event_type") == "RUN_COMPLETED":
            ev_v = str((ev.get("details") or {}).get("verdict") or ev.get("verdict") or "")
            if ev_v and verdict and ev_v != verdict:
                _add_issue("verdict_timeline_mismatch", "error", f"run_metadata verdict ({verdict}) != timeline RUN_COMPLETED verdict ({ev_v})", "run_metadata.json")
                checks["verdict_consistency"] = "INVALID"

    # 7b. Mandatory pointer provenance audit (strict for physical pointer actions; skips semantic UIA/CDP actions)
    ptr_actions = {"observe_pointer", "move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover"}
    valid_origins = {"UTAVO_TEST_INPUT", "TARGET_APPLICATION_INPUT", "OPERATOR_INPUT", "UNKNOWN_INPUT_ORIGIN"}
    run_id_meta = str(run_meta.get("run_id") or "") if isinstance(run_meta, dict) else ""
    ptr_steps_seen = 0
    ptr_ok = True
    explicit_hold_active = False
    unresolved_hold_step = None
    for sdir in step_dirs:
        act_f = sdir / "action.json"
        if not act_f.is_file():
            continue
        ad, _ = _load_json(act_f)
        if not isinstance(ad, dict):
            continue
        iact = str(ad.get("intended_action") or "")
        step_id_expected = str(ad.get("step_id") or "")
        obs = ad.get("observed_response") or {}
        req_params = ad.get("params") or ad.get("requested_params") or {}
        is_physical = (
            iact in ptr_actions
            or obs.get("dispatch_mode") == "physical_pointer"
            or bool(isinstance(req_params, dict) and req_params.get("native_pointer"))
            or "pointer_provenance" in obs
        )
        if not is_physical:
            continue
        ptr_steps_seen += 1
        prov = obs.get("pointer_provenance")
        if not isinstance(prov, dict):
            _add_issue("missing_pointer_provenance", "error", f"Physical pointer step {sdir.name} ({iact}) missing pointer_provenance", f"steps/{sdir.name}/action.json")
            ptr_ok = False
            continue
        origin = prov.get("input_origin")
        if not origin or str(origin) not in valid_origins:
            _add_issue("invalid_pointer_input_origin", "error", f"Pointer step {sdir.name} has missing or invalid input_origin={origin!r}", f"steps/{sdir.name}/action.json")
            ptr_ok = False
        if step_id_expected and str(prov.get("step_id") or "") != step_id_expected:
            _add_issue("pointer_provenance_step_mismatch", "error", f"Pointer provenance step_id={prov.get('step_id')!r} != action step_id={step_id_expected!r}", f"steps/{sdir.name}/action.json")
            ptr_ok = False
        if iact != "observe_pointer":
            prov_run_id = str(prov.get("run_id") or "")
            if run_id_meta and prov_run_id != run_id_meta:
                _add_issue("pointer_provenance_run_mismatch", "error", f"Pointer provenance run_id={prov_run_id!r} != run_metadata run_id={run_id_meta!r}", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not (prov.get("action") or prov.get("requested_operation")):
                _add_issue("missing_pointer_action_identity", "error", f"Pointer step {sdir.name} missing action identity", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not (prov.get("target_executable") or prov.get("target_exe")):
                _add_issue("missing_pointer_target_executable", "error", f"Pointer step {sdir.name} missing target_executable", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            tpid = prov.get("target_pid")
            thwnd = prov.get("target_hwnd")
            if not isinstance(tpid, int) or tpid <= 0:
                _add_issue("missing_pointer_target_pid", "error", f"Pointer step {sdir.name} missing valid target_pid={tpid!r}", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not isinstance(thwnd, int) or thwnd <= 0:
                _add_issue("missing_pointer_target_hwnd", "error", f"Pointer step {sdir.name} missing valid target_hwnd={thwnd!r}", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            verif = obs.get("verification")
            if isinstance(verif, dict) and verif.get("hwnd") and isinstance(thwnd, int) and int(verif["hwnd"]) != thwnd:
                _add_issue("pointer_target_hwnd_mismatch", "error", f"Pointer provenance target_hwnd={thwnd} != verification hwnd={verif['hwnd']}", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not prov.get("coordinate_space"):
                _add_issue("missing_pointer_coordinate_space", "error", f"Pointer step {sdir.name} missing coordinate_space", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            tf = prov.get("coordinate_transform")
            if not isinstance(tf, dict):
                _add_issue("missing_pointer_coordinate_transform", "error", f"Pointer step {sdir.name} missing coordinate_transform (geometry/DPI context)", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            req_c = prov.get("requested_coordinates") or (tf.get("requested") if isinstance(tf, dict) else None)
            if not isinstance(req_c, dict):
                _add_issue("missing_pointer_requested_coords", "error", f"Pointer step {sdir.name} missing requested_coordinates", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            res_c = prov.get("resolved_physical_screen") or (tf.get("resolved_physical") if isinstance(tf, dict) else None)
            if not isinstance(res_c, dict) or "x" not in res_c or "y" not in res_c:
                _add_issue("missing_pointer_resolved_coords", "error", f"Pointer step {sdir.name} missing resolved_physical_screen", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            elif isinstance(tf, dict) and isinstance(tf.get("resolved_physical"), dict) and prov.get("resolved_physical_screen"):
                if prov["resolved_physical_screen"] != tf["resolved_physical"]:
                    _add_issue("pointer_resolved_coords_mismatch", "error", f"Pointer provenance resolved_physical_screen != coordinate_transform.resolved_physical", f"steps/{sdir.name}/action.json")
                    ptr_ok = False
            if not prov.get("dispatch_result"):
                _add_issue("missing_pointer_dispatch_result", "error", f"Pointer step {sdir.name} missing dispatch_result", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not isinstance(prov.get("observed_effect"), dict):
                _add_issue("missing_pointer_observed_effect", "error", f"Pointer step {sdir.name} missing observed_effect", f"steps/{sdir.name}/action.json")
                ptr_ok = False
            if not prov.get("cancellation_state"):
                _add_issue("missing_pointer_cancellation_state", "error", f"Pointer step {sdir.name} missing cancellation_state", f"steps/{sdir.name}/action.json")
                ptr_ok = False
        if iact == "mouse_down":
            explicit_hold_active = True
        elif iact == "mouse_up":
            explicit_hold_active = False
        hs = prov.get("held_state_after") or {}
        if hs and (hs.get("held_buttons") or hs.get("held_keys")):
            if iact == "mouse_down" or (explicit_hold_active and iact in {"move_pointer", "hover", "observe_pointer"}):
                unresolved_hold_step = (sdir.name, hs)
            else:
                _add_issue("stuck_pointer_input_state", "error", f"Pointer step {sdir.name} left held input state: {hs}", f"steps/{sdir.name}/action.json")
                ptr_ok = False
                unresolved_hold_step = None
        else:
            unresolved_hold_step = None
    if unresolved_hold_step is not None:
        sname, shs = unresolved_hold_step
        _add_issue("stuck_pointer_input_state", "error", f"Run ended with unreleased held input state after {sname}: {shs}", f"steps/{sname}/action.json")
        ptr_ok = False
    checks["pointer_provenance"] = ("COMPLETE" if ptr_ok else "INVALID") if ptr_steps_seen > 0 else "NOT_APPLICABLE"

    # 7b. UTAVO v1.5.0 anti-fabrication & consistency checks
    v150_ok = True
    # (a) Cleanup receipt consistency: cleanup_succeeded=True cannot coexist with residual_pids/residual_paths
    cr_meta = run_meta.get("cleanup_receipt") if isinstance(run_meta, dict) else None
    if isinstance(cr_meta, dict):
        if cr_meta.get("succeeded") is True and (cr_meta.get("residual_pids") or cr_meta.get("residual_paths")):
            _add_issue(
                "cleanup_receipt_inconsistent",
                "error",
                "cleanup_receipt claims succeeded=True while residual_pids or residual_paths are non-empty",
                "run.json",
            )
            v150_ok = False
    # (b) 4-dimension verdict contradiction check
    fdv = run_meta.get("four_dimension_verdict") if isinstance(run_meta, dict) else None
    if isinstance(fdv, dict):
        dim_vals = [fdv.get("behavior"), fdv.get("environment"), fdv.get("evidence"), fdv.get("cleanup")]
        if fdv.get("overall_qualification_status") == "VERIFIED_PASS" and any(v != "VERIFIED_PASS" for v in dim_vals):
            _add_issue(
                "verdict_dimension_contradiction",
                "error",
                f"overall_qualification_status=VERIFIED_PASS contradicts dimension verdicts {dim_vals}",
                "run.json",
            )
            v150_ok = False
    # (c) Provenance mismatch on PASSED run
    prov_meta = run_meta.get("application_provenance") if isinstance(run_meta, dict) else None
    if isinstance(prov_meta, dict) and verdict == "PASSED" and prov_meta.get("provenance_valid") is False:
        _add_issue(
            "provenance_mismatch_on_pass",
            "error",
            f"Run verdict is PASSED while application_provenance.provenance_valid is False ({prov_meta.get('mismatch_reasons')})",
            "run.json",
        )
        v150_ok = False
    # (d) Action journal integrity: unacknowledged DISPATCHED action on PASSED run
    aj_path = evidence_dir / "action_journal.json"
    if aj_path.is_file():
        aj_data, _ = _load_json(aj_path)
        if isinstance(aj_data, list) and verdict == "PASSED":
            unresolved = [e for e in aj_data if isinstance(e, dict) and str(e.get("state", "")).upper() in ("DISPATCHED", "UNKNOWN")]
            if unresolved:
                _add_issue(
                    "unacknowledged_dispatched_action",
                    "error",
                    f"PASSED run has {len(unresolved)} unresolved DISPATCHED/UNKNOWN action journal entries",
                    "action_journal.json",
                )
                v150_ok = False
    # (e) Step timestamp monotonicity check
    step_list = run_meta.get("step_results") if isinstance(run_meta, dict) else None
    if isinstance(step_list, list) and len(step_list) >= 2:
        prev_ts = None
        for sr in step_list:
            ts = sr.get("started_at") if isinstance(sr, dict) else None
            if isinstance(ts, str) and ts:
                if prev_ts is not None and ts < prev_ts:
                    _add_issue(
                        "non_monotonic_step_timestamps",
                        "error",
                        f"Step {sr.get('step_id')} started_at={ts} precedes previous step started_at={prev_ts}",
                        "run.json",
                    )
                    v150_ok = False
                    break
                prev_ts = ts
    checks["v150_integrity"] = "COMPLETE" if v150_ok else "INVALID"

    # 8. Human-readable report
    checks["human_report"] = "COMPLETE" if (evidence_dir / "report.md").is_file() else "MISSING"
    if checks["human_report"] == "MISSING":
        _add_issue("missing_report_md", "warning", "report.md is missing", "report.md")

    error_issues = [i for i in issues if i["severity"] == "error"]
    warning_issues = [i for i in issues if i["severity"] != "error"]
    complete = len(error_issues) == 0
    if complete:
        status = "COMPLETE_WITH_WARNINGS" if warning_issues else "COMPLETE"
    else:
        status = "INVALID" if any(v == "INVALID" for v in checks.values()) else "INCOMPLETE"
    return {
        "audited_at_utc": utc_now_iso(),
        "evidence_dir": str(evidence_dir),
        "run_id": run_meta.get("run_id"),
        "scenario_id": run_meta.get("scenario_id"),
        "target_verdict": verdict,
        "complete": complete,
        "status": status,
        "event_count": len(events),
        "step_dir_count": len(step_dirs),
        "screenshot_count": len(sp_data),
        "assertion_count": len(assertions_data),
        "checks": checks,
        "error_count": len(error_issues),
        "warning_count": len(issues) - len(error_issues),
        "issues": issues,
    }
