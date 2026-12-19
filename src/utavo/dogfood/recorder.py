"""UTAVO Dogfood Flight Recorder ? durable append-only event stream, step artifacts, state diffs, and reports."""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import (
    AssertionResult,
    DogfoodRun,
    DogfoodScenario,
    DogfoodStep,
    DogfoodVerdict,
    ProviderIdentity,
    ScreenshotProvenance,
    StepResult,
    utc_now_iso,
)
from .safety import redact_sensitive_text, sha256_file

FLIGHT_RECORDER_SCHEMA_VERSION = 1
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# Material GUI actions that should trigger automatic before/after screenshots under DETAILED/DIAGNOSTIC or STANDARD
MATERIAL_GUI_ACTIONS = frozenset({
    "launch_application",
    "attach_application",
    "restart_application",
    "activate_control",
    "click",
    "focus",
    "enter_text",
    "type_text",
    "send_keys",
    "scroll",
    "select",
    "select_option",
    "navigate_view",
    "resize_window",
    "minimize_window",
    "restore_window",
    "close_application",
    "observe_scrollback",
})

TERMINAL_COMMAND_ACTIONS = frozenset({
    "run_command",
    "type_text",
    "send_keys",
    "enter_text",
    "observe_scrollback",
})

TERMINAL_OUTPUT_ACTIONS = frozenset({
    "observe_text",
    "observe_scrollback",
    "run_command",
    "wait_for_state",
    "wait_for_control_value",
})


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", value.strip()).strip("-").lower()
    return (slug[:48] or "step")


def validate_png_file(path: Path) -> Tuple[str, Optional[str], Tuple[int, int]]:
    """Inspect a PNG file using the shared spatial per-channel blank/corruption validator."""
    from .visual_obs import validate_screenshot_file

    res = validate_screenshot_file(path)
    return str(res["status"]), res.get("error"), (int(res.get("width", 0)), int(res.get("height", 0)))


def compute_state_diff(
    before: Dict[str, Any],
    after: Dict[str, Any],
    *,
    expect_change: Optional[bool] = None,
) -> Dict[str, Any]:
    """Compute a structured semantic diff between before and after application state snapshots."""
    if not before and not after:
        return {
            "classification": "OBSERVATION_UNAVAILABLE",
            "observation_boundary": "no_state_snapshot_available",
            "changed_fields": {},
            "unchanged_fields": [],
        }

    all_keys = sorted(set(before.keys()) | set(after.keys()))
    changed: Dict[str, Dict[str, Any]] = {}
    unchanged: List[str] = []
    ignore_keys = {"captured_at", "elapsed_ms", "observation_boundary"}

    for k in all_keys:
        if k in ignore_keys:
            continue
        b_val = before.get(k)
        a_val = after.get(k)
        if b_val != a_val:
            changed[k] = {"before": b_val, "after": a_val}
        else:
            unchanged.append(k)

    has_change = len(changed) > 0
    if expect_change is True:
        classification = "EXPECTED_CHANGE" if has_change else "UNEXPECTED_UNCHANGED"
    elif expect_change is False:
        classification = "EXPECTED_UNCHANGED" if not has_change else "UNEXPECTED_CHANGE"
    else:
        classification = "EXPECTED_CHANGE" if has_change else "EXPECTED_UNCHANGED"

    return {
        "classification": classification,
        "observation_boundary": after.get("observation_boundary") or before.get("observation_boundary") or "provider_observed_surface",
        "changed_count": len(changed),
        "changed_fields": changed,
        "unchanged_fields": unchanged,
    }


def collect_process_snapshot(owned_pids: Sequence[int], label: str) -> Dict[str, Any]:
    """Collect a bounded process tree observation for owned PIDs only (never system-wide surveillance)."""
    snap: Dict[str, Any] = {
        "label": label,
        "timestamp_utc": utc_now_iso(),
        "owned_root_pids": list(dict.fromkeys(int(p) for p in owned_pids if p)),
        "processes": [],
        "observation_boundary": "owned_process_tree_only",
    }
    if not snap["owned_root_pids"]:
        return snap
    try:
        import psutil  # type: ignore

        seen: set[int] = set()
        for root_pid in snap["owned_root_pids"]:
            if not psutil.pid_exists(root_pid):
                snap["processes"].append({"pid": root_pid, "status": "exited"})
                continue
            try:
                proc = psutil.Process(root_pid)
                tree = [proc] + proc.children(recursive=True)
                for p in tree:
                    if p.pid in seen:
                        continue
                    seen.add(p.pid)
                    try:
                        mem = p.memory_info()
                        cpu = p.cpu_times()
                        snap["processes"].append({
                            "pid": p.pid,
                            "ppid": p.ppid(),
                            "name": p.name(),
                            "exe": p.exe() if hasattr(p, "exe") else None,
                            "status": p.status(),
                            "create_time": p.create_time(),
                            "memory_rss_mb": round(mem.rss / (1024 * 1024), 3),
                            "cpu_user_s": round(cpu.user, 4),
                            "cpu_system_s": round(cpu.system, 4),
                            "is_root": p.pid == root_pid,
                        })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        snap["processes"].append({"pid": p.pid, "status": "inaccessible_or_exited"})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                snap["processes"].append({"pid": root_pid, "status": "inaccessible_or_exited"})
    except ImportError:
        from .process_tree import collect_descendant_identities, snapshot_process_table
        snap["observation_boundary"] = "win32_toolhelp32_snapshot" if os.name == "nt" else "posix_proc_snapshot"
        table = snapshot_process_table()
        seen: set[int] = set()
        for root_pid in snap["owned_root_pids"]:
            descendants = collect_descendant_identities([root_pid], table=table)
            for ident in descendants:
                if ident.pid in seen:
                    continue
                seen.add(ident.pid)
                tinfo = table.get(ident.pid)
                snap["processes"].append({
                    "pid": ident.pid,
                    "ppid": ident.parent_pid,
                    "name": tinfo.get("name") if tinfo else None,
                    "exe": ident.executable_path,
                    "creation_time": ident.creation_time,
                    "status": "running" if tinfo is not None else "inaccessible_or_exited",
                    "role": ident.role,
                    "depth": ident.depth,
                })
    return snap


class FlightRecorder:
    """Durable, append-only Flight Recorder integrated into UTAVO's existing Dogfood evidence directory."""

    def __init__(
        self,
        evidence_dir: Path,
        scenario: DogfoodScenario,
        run_id: str,
        provider_identity: ProviderIdentity,
    ) -> None:
        self.evidence_dir = evidence_dir
        self.scenario = scenario
        self.run_id = run_id
        self.provider_identity = provider_identity
        self.redact = scenario.evidence.redact_secrets
        self.recording_level = scenario.evidence.recording_level
        self.max_evidence_bytes = scenario.evidence.max_evidence_bytes
        self.t0 = time.monotonic()
        self.seq = 0
        self.budget_exhausted = False
        self.total_bytes_written = 0
        self.dedup_index: Dict[str, str] = {}
        self.dedup_hits = 0
        self.process_observations: List[Dict[str, Any]] = []
        self.step_dirs: Dict[str, Path] = {}
        self.step_index_map: Dict[str, int] = {}
        self.events_cache: List[Dict[str, Any]] = []

        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "screenshots").mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "steps").mkdir(parents=True, exist_ok=True)
        self.timeline_path = self.evidence_dir / "timeline.jsonl"

        # Persist scenario.json immediately so even an interrupted run is self-describing
        self._write_json(self.evidence_dir / "scenario.json", scenario.canonical_dict())

    def _serialize(self, payload: Any) -> str:
        text = json.dumps(payload, indent=2, ensure_ascii=True, default=str)
        if self.redact:
            text = redact_sensitive_text(text)
        return text

    def _write_json(self, path: Path, payload: Any) -> Optional[Path]:
        if self.budget_exhausted:
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        text = self._serialize(payload)
        encoded = text.encode("utf-8")
        if self.total_bytes_written + len(encoded) > self.max_evidence_bytes:
            self.budget_exhausted = True
            return None
        path.write_bytes(encoded)
        self.total_bytes_written += len(encoded)
        return path

    def emit(
        self,
        event_type: str,
        *,
        step_id: Optional[str] = None,
        action_id: Optional[str] = None,
        parent_action_id: Optional[str] = None,
        observation_ref: Optional[str] = None,
        evidence_ref: Optional[str] = None,
        error_classification: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a single structured event to timeline.jsonl and flush immediately."""
        self.seq += 1
        elapsed_ms = round((time.monotonic() - self.t0) * 1000.0, 2)
        event: Dict[str, Any] = {
            "schema_version": FLIGHT_RECORDER_SCHEMA_VERSION,
            "event_id": f"{self.run_id}-ev-{self.seq:05d}",
            "seq": self.seq,
            "run_id": self.run_id,
            "scenario_id": self.scenario.id,
            "step_id": step_id,
            "action_id": action_id,
            "parent_action_id": parent_action_id,
            "timestamp_utc": utc_now_iso(),
            "elapsed_ms": elapsed_ms,
            "event_type": event_type,
            "target_identity": {
                "product": self.scenario.target.product,
                "kind": self.scenario.target.kind,
                "executable": self.scenario.target.executable,
            },
            "provider_identity": self.provider_identity.model_dump(mode="json"),
            "observation_ref": observation_ref,
            "evidence_ref": evidence_ref,
            "error_classification": error_classification,
            "details": details or {},
        }
        line = json.dumps(event, ensure_ascii=True, default=str)
        if self.redact:
            line = redact_sensitive_text(line)
        with self.timeline_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        self.total_bytes_written += len(line.encode("utf-8")) + 1
        self.events_cache.append(event)
        return event

    def step_dir_for(self, index_1based: int, step_id: str) -> Path:
        if step_id in self.step_dirs:
            return self.step_dirs[step_id]
        dirname = f"{index_1based:03d}-{_slugify(step_id)}"
        d = self.evidence_dir / "steps" / dirname
        d.mkdir(parents=True, exist_ok=True)
        self.step_dirs[step_id] = d
        self.step_index_map[step_id] = index_1based
        return d

    def record_step_action(
        self,
        index_1based: int,
        step: DogfoodStep,
        sr: StepResult,
        *,
        action_id: str,
        target_info: Optional[Dict[str, Any]] = None,
    ) -> Path:
        sdir = self.step_dir_for(index_1based, step.id)
        obs = sr.observation if isinstance(sr.observation, dict) else {}
        action_payload: Dict[str, Any] = {
            "action_id": action_id,
            "step_index": index_1based,
            "step_id": step.id,
            "phase": step.phase,
            "intended_action": step.action,
            "description": step.description,
            "expected_behavior": step.params.get("expected_behavior") or step.description or f"Execute {step.action}",
            "provider": self.provider_identity.model_dump(mode="json"),
            "target": target_info or {
                "product": self.scenario.target.product,
                "executable": self.scenario.target.executable,
            },
            "selector": step.selector.model_dump(mode="json", exclude_none=True) if step.selector else None,
            "dispatched_input": {
                "value": step.value,
                "command": step.command,
                "params": step.params,
            },
            "dispatch_succeeded": sr.verdict.value == "PASSED",
            "verdict": sr.verdict.value,
            "duration_ms": round(sr.duration_ms, 2),
            "error": sr.error,
            "observed_response": {
                k: v for k, v in obs.items() if k not in {"raw_bytes"}
            },
            "timestamp_utc": utc_now_iso(),
        }
        out = sdir / "action.json"
        self._write_json(out, action_payload)

        # Write command.json for terminal / CLI command actions
        if step.action in TERMINAL_COMMAND_ACTIONS or step.command:
            cmd_payload = {
                "action_id": action_id,
                "step_id": step.id,
                "action": step.action,
                "requested_command": step.command or step.value or step.params.get("keys"),
                "dispatched_text": step.value if step.action in {"type_text", "enter_text", "send_keys"} else None,
                "argument_vector": step.command,
                "working_directory": step.params.get("cwd") or self.scenario.target.working_dir,
                "target_tab": obs.get("active_tab") or step.params.get("expected_tab"),
                "shell_identity": obs.get("shell_identity") or obs.get("profile_info"),
                "focus_verified": obs.get("focus_verified"),
                "dispatch_timestamp_utc": utc_now_iso(),
                "submission_event": step.action == "send_keys" and ("enter" in str(step.value or "").lower() or "{enter}" in str(step.value or "").lower()),
                "exit_code": sr.exit_code,
                "duration_ms": round(sr.duration_ms, 2),
            }
            self._write_json(sdir / "command.json", cmd_payload)

        # Write terminal_output.json when terminal output / OCR / scrollback / CLI output is present
        if step.action in TERMINAL_OUTPUT_ACTIONS or any(k in obs for k in ("ocr_text", "raw_ocr_text", "stdout", "scrollback_frames", "terminal_classification")):
            raw_ocr = obs.get("raw_ocr_text") if "raw_ocr_text" in obs else obs.get("ocr_text")
            norm_ocr = obs.get("normalized_text")
            if norm_ocr is None and isinstance(raw_ocr, str):
                norm_ocr = " ".join(raw_ocr.split())
            classification = obs.get("terminal_classification") or obs.get("observation_status")
            if not classification:
                if sr.verdict.value == "PASSED":
                    classification = "OUTPUT_OBSERVED" if (raw_ocr or sr.stdout) else "COMMAND_EXECUTION_VERIFIED"
                else:
                    classification = "OUTPUT_INCONCLUSIVE" if "ocr" in step.action or "observe" in step.action else "COMMAND_FAILED"
            term_payload = {
                "action_id": action_id,
                "step_id": step.id,
                "classification": classification,
                "raw_ocr_text": raw_ocr,
                "normalized_text": norm_ocr,
                "stdout": sr.stdout,
                "stderr": sr.stderr,
                "expected_tokens": step.params.get("expected_tokens") or ([step.params["contains"]] if "contains" in step.params else []),
                "matched_tokens": obs.get("matched_tokens"),
                "scrollback_frames": obs.get("scrollback_frames"),
                "observed_lines": obs.get("observed_lines"),
                "observation_boundary": obs.get("observation_boundary") or "visible_terminal_surface",
                "timestamp_utc": utc_now_iso(),
            }
            self._write_json(sdir / "terminal_output.json", term_payload)

        return out

    def record_step_state_and_diff(
        self,
        index_1based: int,
        step: DogfoodStep,
        before_state: Dict[str, Any],
        after_state: Dict[str, Any],
    ) -> Dict[str, Any]:
        sdir = self.step_dir_for(index_1based, step.id)
        if before_state:
            self._write_json(sdir / "state_before.json", before_state)
        if after_state:
            self._write_json(sdir / "state_after.json", after_state)
        expect_change = step.params.get("expect_state_change")
        diff = compute_state_diff(before_state, after_state, expect_change=expect_change)
        if before_state.get("window_title") and not after_state.get("window_title") and step.action != "close_application":
            diff["classification"] = "unexpected_target_disappearance"
            diff["transition_type"] = "unexpected_window_loss"
        self._write_json(sdir / "state_diff.json", diff)
        return diff

    def record_close_transition(
        self,
        index_1based: int,
        step: DogfoodStep,
        before_state: Dict[str, Any],
        result: StepResult,
    ) -> Dict[str, Any]:
        """Record an explicit terminal lifecycle transition for intentional close_application without fabricating an after-window snapshot."""
        sdir = self.step_dir_for(index_1based, step.id)
        if before_state:
            self._write_json(sdir / "state_before.json", before_state)
        obs = result.observation if isinstance(result.observation, dict) else {}
        residual = list(obs.get("residual_pids") or [])
        terminated = list(obs.get("owned_pids_terminated") or [])
        clean = (result.verdict == DogfoodVerdict.PASSED) and (len(residual) == 0)
        diff = {
            "classification": "expected_terminal_closure" if clean else "closure_incomplete",
            "transition_type": "target_window_closed",
            "dispatched_action": step.action,
            "before_window_title": before_state.get("window_title"),
            "before_pid": before_state.get("bound_pid"),
            "window_disappeared": clean,
            "process_terminated": len(residual) == 0,
            "terminated_pids": terminated,
            "residual_pids": residual,
            "after_state_omitted_reason": "target_window_closed_no_post_window_surface",
            "changed_count": 1 if clean else 0,
            "changed": {"lifecycle_state": {"before": "running", "after": "closed" if clean else "residual_running"}},
            "observation_boundary": "terminal_lifecycle_transition",
        }
        self._write_json(sdir / "state_diff.json", diff)
        return diff

    def register_screenshot(
        self,
        index_1based: int,
        step_id: str,
        action_id: str,
        stage: str,
        meta: Dict[str, Any],
        *,
        copy_to_step: bool = True,
    ) -> ScreenshotProvenance:
        """Validate, deduplicate-track, copy to step folder, and return ScreenshotProvenance."""
        src_path = Path(str(meta.get("file_path") or ""))
        sdir = self.step_dir_for(index_1based, step_id)
        stage_filename = f"{stage}.png"
        dest_path = sdir / stage_filename
        final_path = src_path

        if copy_to_step and src_path.is_file() and src_path.resolve() != dest_path.resolve():
            try:
                shutil.copy2(src_path, dest_path)
                final_path = dest_path
                self.total_bytes_written += dest_path.stat().st_size
            except Exception:
                final_path = src_path

        from .visual_obs import validate_screenshot_file
        v_detail = validate_screenshot_file(final_path)
        validity = str(v_detail.get("status", "invalid"))
        val_err = v_detail.get("error")
        w, h = int(v_detail.get("width", 0) or 0), int(v_detail.get("height", 0) or 0)
        if not meta.get("success", True):
            validity = "failed"
            val_err = str(meta.get("error") or val_err or "Screenshot capture failed")
        elif meta.get("capture_scope") not in {None, "", "target_window", "webview2_content", "target_region"}:
            validity = "wrong_scope"
            val_err = f"Unexpected capture_scope: {meta.get('capture_scope')}"
        elif (
            meta.get("occlusion_state") in {"occluded", "partially_occluded"}
            and str(meta.get("capture_method", "")) not in {"win32_print_window", "win32_print_window_region_crop", "webview2_cdp_page_screenshot"}
        ):
            validity = "occluded"
            val_err = f"Desktop-crop capture is {meta.get('occlusion_state')}; refused as valid evidence"

        digest = sha256_file(final_path) if final_path.is_file() else ""
        size_bytes = final_path.stat().st_size if final_path.is_file() else 0
        dedup_from: Optional[str] = None
        if digest and self.scenario.evidence.deduplicate_screenshots:
            if digest in self.dedup_index:
                dedup_from = self.dedup_index[digest]
                self.dedup_hits += 1
            else:
                self.dedup_index[digest] = str(final_path.relative_to(self.evidence_dir).as_posix()) if str(final_path).startswith(str(self.evidence_dir)) else str(final_path)

        prov = ScreenshotProvenance(
            artifact_id=f"screenshot:{step_id}:{stage}:{self.seq + 1}",
            run_id=self.run_id,
            scenario_id=self.scenario.id,
            step_id=step_id,
            action_id=action_id,
            capture_stage=stage,
            validity_status=validity,
            pixel_decoded=v_detail.get("pixel_decoded"),
            decoder_available=v_detail.get("decoder_available"),
            verification_reason=v_detail.get("reason_code"),
            deduplicated_from=dedup_from,
            timestamp=utc_now_iso(),
            pid=meta.get("pid"),
            owner_pid=meta.get("owner_pid") or meta.get("pid"),
            hwnd=meta.get("hwnd"),
            process_executable=meta.get("executable") or self.scenario.target.executable,
            target_executable_sha256=meta.get("target_executable_sha256"),
            process_creation_time=meta.get("process_creation_time"),
            window_id=str(meta.get("window_id")) if meta.get("window_id") is not None else None,
            window_title=meta.get("window_title"),
            window_bounds=meta.get("window_bounds"),
            client_bounds=meta.get("client_bounds"),
            dpi_scale=meta.get("dpi_scale"),
            occlusion_state=meta.get("occlusion_state"),
            capture_method=str(meta.get("capture_method", "unknown")),
            capture_scope=str(meta.get("capture_scope", "target_window")),
            width=int(meta.get("width") or w or 0),
            height=int(meta.get("height") or h or 0),
            success=bool(meta.get("success", True)) and validity == "valid",
            degraded=bool(meta.get("degraded", False)),
            error=val_err or meta.get("error"),
            file_path=str(final_path),
            size_bytes=size_bytes,
            sha256=digest or "",
        )
        rel_ref = str(final_path.relative_to(self.evidence_dir).as_posix()) if final_path.is_file() and str(final_path).startswith(str(self.evidence_dir)) else str(final_path)
        self.emit(
            "EVIDENCE_CAPTURED",
            step_id=step_id,
            action_id=action_id,
            evidence_ref=rel_ref,
            error_classification=None if validity == "valid" else f"SCREENSHOT_{validity.upper()}",
            details={
                "kind": "screenshot",
                "stage": stage,
                "validity_status": validity,
                "sha256": prov.sha256,
                "dimensions": f"{prov.width}x{prov.height}",
                "deduplicated_from": dedup_from,
            },
        )
        return prov

    def record_process_observation(self, label: str, owned_pids: Sequence[int]) -> Dict[str, Any]:
        snap = collect_process_snapshot(owned_pids, label)
        self.process_observations.append(snap)
        # Persist incrementally
        self._write_json(self.evidence_dir / "process_observations.json", self.process_observations)
        return snap

    def record_assertions(self, assertions: List[AssertionResult]) -> None:
        dumped = [a.model_dump(mode="json") for a in assertions]
        self._write_json(self.evidence_dir / "assertions.json", dumped)
        # Also write sentinel_verification.json & step-level assertions.json on the last executed step if applicable
        if self.step_dirs and assertions:
            last_step_id = list(self.step_dirs.keys())[-1]
            last_dir = self.step_dirs[last_step_id]
            self._write_json(last_dir / "assertions.json", dumped)
            sentinel_asserts = [a for a in dumped if a.get("type") in {"file_exists", "file_hash_equals", "json_field_equals"}]
            if sentinel_asserts:
                self._write_json(last_dir / "sentinel_verification.json", sentinel_asserts)

    def finalize(self, run: DogfoodRun) -> Dict[str, Any]:
        corr_steps: List[Dict[str, Any]] = []
        shots_by_step: Dict[str, List[Dict[str, Any]]] = {}
        for sh in run.screenshots:
            shots_by_step.setdefault(sh.step_id, []).append({
                "artifact_id": sh.artifact_id,
                "capture_scope": sh.capture_scope,
                "sha256": sh.sha256,
                "validity_status": sh.validity_status,
            })
        for idx, sr in enumerate(run.step_results, start=1):
            corr_steps.append({
                "step_index": idx,
                "step_id": sr.step_id,
                "action_id": f"{run.run_id}-act-{idx:03d}",
                "action": sr.action,
                "verdict": sr.verdict.value,
                "screenshots": shots_by_step.get(sr.step_id, []),
            })
        self._write_json(
            self.evidence_dir / "correlation_map.json",
            {
                "schema_version": 1,
                "run_id": run.run_id,
                "scenario_id": run.scenario_id,
                "lifecycle_state": run.lifecycle_state.value,
                "cleanup_state": run.cleanup_state.value,
                "launch_lane": run.launch_lane,
                "ulvo_session_id": run.ulvo_session_id,
                "steps": corr_steps,
            },
        )
        """Write run_metadata.json, screenshot_provenance.json, evidence_governance.json, and report.md."""
        self._write_json(
            self.evidence_dir / "screenshot_provenance.json",
            [s.model_dump(mode="json") for s in run.screenshots],
        )
        self._write_json(
            self.evidence_dir / "process_observations.json",
            self.process_observations,
        )
        run_meta = {
            "schema_version": FLIGHT_RECORDER_SCHEMA_VERSION,
            "run_id": run.run_id,
            "scenario_id": run.scenario_id,
            "scenario_name": run.scenario_name,
            "scenario_hash": run.scenario_hash,
            "session_mode": run.session_mode,
            "recording_level": run.recording_level,
            "target_product": run.target_product,
            "target_version": run.target_version,
            "target_executable": run.target_executable,
            "target_executable_sha256": run.actual_executable_sha256 or run.target_executable_sha256,
            "expected_executable_sha256": run.expected_executable_sha256,
            "actual_executable_sha256": run.actual_executable_sha256,
            "executable_identity": {
                "expected_executable": run.target_executable,
                "expected_sha256": run.expected_executable_sha256,
                "actual_executable": run.target_executable,
                "actual_sha256": run.actual_executable_sha256,
                "launcher_executable": run.launcher_executable,
                "launcher_sha256": run.launcher_executable_sha256,
                "launcher_pid": run.launcher_pid,
                "launched_pid": run.launched_pid,
                "child_pids": run.child_pids,
                "pinned": bool(run.expected_executable_sha256),
            },
            "provider_identity": run.provider_identity.model_dump(mode="json"),
            "approval_id": run.approval_id,
            "authority_level": run.authority_level.value,
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "duration_ms": round(run.duration_ms, 2),
            "verdict": run.verdict.value,
            "interrupted": run.interrupted,
            "cancelled": run.cancelled,
            "errors": run.errors,
            "limitations": run.limitations,
            "step_count": len(run.step_results),
            "assertion_count": len(run.assertion_results),
            "screenshot_count": len(run.screenshots),
            "event_count": self.seq,
        }
        self._write_json(self.evidence_dir / "run_metadata.json", run_meta)

        governance = {
            "recording_level": self.recording_level,
            "max_evidence_bytes": self.max_evidence_bytes,
            "total_bytes_written": self.total_bytes_written,
            "budget_exhausted": self.budget_exhausted,
            "deduplicate_screenshots": self.scenario.evidence.deduplicate_screenshots,
            "unique_screenshot_hashes": len(self.dedup_index),
            "screenshot_dedup_hits": self.dedup_hits,
            "dedup_index": self.dedup_index,
        }
        self._write_json(self.evidence_dir / "evidence_governance.json", governance)

        # Generate human-readable chronological report.md
        report_md = self._build_markdown_report(run)
        (self.evidence_dir / "report.md").write_text(report_md, encoding="utf-8")
        return governance

    def _build_markdown_report(self, run: DogfoodRun) -> str:
        lines: List[str] = [
            f"# UTAVO Dogfood Run Report ? `{run.scenario_id}`",
            "",
            f"- **Run ID**: `{run.run_id}`",
            f"- **Scenario**: {run.scenario_name} (`{run.scenario_id}`)",
            f"- **Verdict**: **{run.verdict.value}** (Session Mode: `{run.session_mode}`, Recording Level: `{run.recording_level}`)",
            f"- **Target**: `{run.target_product}` ({run.target_executable or 'N/A'})",
            f"- **Executable SHA-256**: `{run.target_executable_sha256 or 'N/A'}`",
            f"- **Provider**: `{run.provider_identity.interaction_provider}` / `{run.provider_identity.interaction_backend}` / `{run.provider_identity.runtime_provider}`",
            f"- **Started**: `{run.started_at}` | **Finished**: `{run.finished_at}` | **Duration**: `{run.duration_ms:.1f} ms`",
            f"- **Cleanup Succeeded**: `{run.cleanup_receipt.succeeded}` (Terminated PIDs: `{run.cleanup_receipt.owned_pids_terminated}`, Residual PIDs: `{run.cleanup_receipt.residual_pids}`)",
            "",
            "## Chronological Step Timeline",
            "",
        ]
        for idx, sr in enumerate(run.step_results, 1):
            step_ev = [e for e in self.events_cache if e.get("step_id") == sr.step_id]
            lines.append(f"### Step {idx:02d} ? `{sr.step_id}` (`{sr.action}`) ? **{sr.verdict.value}** ({sr.duration_ms:.1f} ms)")
            lines.append("")
            for ev in step_ev:
                sec = ev["elapsed_ms"] / 1000.0
                mins = int(sec // 60)
                rem = sec - mins * 60
                ref = f" -> `{ev['evidence_ref']}`" if ev.get("evidence_ref") else ""
                err = f" [{ev['error_classification']}]" if ev.get("error_classification") else ""
                lines.append(f"- `{mins:02d}:{rem:06.3f}` **{ev['event_type']}**{err}{ref}")
            if sr.error:
                lines.append(f"- **Error**: `{sr.error}`")
            sdir = self.step_dirs.get(sr.step_id)
            if sdir and sdir.is_dir():
                files = sorted(p.name for p in sdir.iterdir() if p.is_file())
                lines.append(f"- **Step Evidence**: {', '.join(f'`{f}`' for f in files)}")
            lines.append("")

        lines.append("## Independent Assertions")
        lines.append("")
        if not run.assertion_results:
            lines.append("_No assertions evaluated._")
        else:
            for a in run.assertion_results:
                lines.append(f"- **{a.verdict.value}** `{a.assertion_id}` (`{a.type}`, meaningful=`{a.meaningful}`): {a.message}")
        lines.append("")

        if run.errors:
            lines.append("## Errors")
            lines.append("")
            for err in run.errors:
                lines.append(f"- {err}")
            lines.append("")

        if run.limitations:
            lines.append("## Limitations & Observation Boundaries")
            lines.append("")
            for lim in run.limitations:
                lines.append(f"- {lim}")
            lines.append("")

        return "\n".join(lines)
