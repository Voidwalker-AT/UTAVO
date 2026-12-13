"""Independent Evidence Completeness Auditor for UTAVO Dogfood runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import utc_now_iso
from .recorder import MATERIAL_GUI_ACTIONS, validate_png_file
from .safety import sha256_file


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
                if not (sdir / "state_diff.json").is_file():
                    _add_issue("missing_state_diff", "warning", f"Missing state_diff.json for GUI step {sdir.name}", f"steps/{sdir.name}/state_diff.json")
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
                validity, val_err, _ = validate_png_file(fpath)
                if validity != "valid":
                    _add_issue(f"screenshot_png_{validity}", "error", f"Invalid PNG {fpath.name}: {val_err}", str(fpath))
                    shots_ok = False
            checks["screenshots"] = "COMPLETE" if shots_ok else "INVALID"
    else:
        checks["screenshots"] = "NOT_APPLICABLE" if provider_name != "desktop" else "MISSING"

    require_shots = bool((scenario_data or {}).get("evidence", {}).get("require_screenshots", False))
    if require_shots and len([s for s in sp_data if s.get("validity_status") == "valid"]) == 0:
        _add_issue("missing_required_screenshots", "error", "Scenario requires screenshots but zero valid screenshots were recorded", "screenshot_provenance.json")
        checks["screenshots"] = "MISSING"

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

    # 7b. Target executable identity & timeline verdict consistency
    meta_sha = ""
    if isinstance(run_meta.get("target"), dict):
        meta_sha = str(run_meta["target"].get("executable_sha256") or "")
    if not meta_sha:
        meta_sha = str(run_meta.get("executable_sha256") or "")
    sc_sha = str(((scenario_data or {}).get("target") or {}).get("executable_sha256") or "")
    if meta_sha and sc_sha and meta_sha.lower() != sc_sha.lower():
        _add_issue("target_identity_mismatch", "error", f"run_metadata target executable_sha256 ({meta_sha[:12]}) != scenario.json ({sc_sha[:12]})", "run_metadata.json")
        checks["target_identity"] = "INVALID"
    for sdir in step_dirs:
        act_f = sdir / "action.json"
        if act_f.is_file():
            ad, _ = _load_json(act_f)
            if isinstance(ad, dict) and ad.get("intended_action") == "launch_application":
                obs_sha = str((ad.get("observed_response") or {}).get("executable_sha256") or "")
                if meta_sha and obs_sha and meta_sha.lower() != obs_sha.lower():
                    _add_issue("target_identity_mismatch", "error", f"run_metadata executable_sha256 ({meta_sha[:12]}) != launch observed ({obs_sha[:12]})", "run_metadata.json")
                    checks["target_identity"] = "INVALID"
    for ev in events:
        if ev.get("event_type") == "RUN_COMPLETED":
            ev_v = str((ev.get("details") or {}).get("verdict") or ev.get("verdict") or "")
            if ev_v and verdict and ev_v != verdict:
                _add_issue("verdict_timeline_mismatch", "error", f"run_metadata verdict ({verdict}) != timeline RUN_COMPLETED verdict ({ev_v})", "run_metadata.json")
                checks["verdict_consistency"] = "INVALID"

    # 8. Human-readable report
    checks["human_report"] = "COMPLETE" if (evidence_dir / "report.md").is_file() else "MISSING"
    if checks["human_report"] == "MISSING":
        _add_issue("missing_report_md", "warning", "report.md is missing", "report.md")

    error_issues = [i for i in issues if i["severity"] == "error"]
    complete = len(error_issues) == 0
    status = "COMPLETE" if complete else ("INVALID" if any(v == "INVALID" for v in checks.values()) else "INCOMPLETE")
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
