"""Windows Desktop interaction provider (UIA + Win32 + Scoped WebView2 CDP + Visual Observation + Scoped Input)."""

from __future__ import annotations

from .windows_uia import enumerate_windows_topology

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..execution.process_control import ManagedProcessHandle
from ..execution.ulvo_runner import UlvoExecutionSession
from .cdp_client import LoopbackCdpClient, find_free_loopback_port, wait_for_cdp_page_ws
from .models import (
    DogfoodScenario,
    DogfoodSelector,
    DogfoodStep,
    CapabilityStatus,
    CleanupState,
    DogfoodVerdict,
    LaunchLane,
    HTTP_ONLY_ACTIONS,
    ProviderCapabilityReport,
    ProviderIdentity,
    SUPPORTED_ACTIONS,
    StepResult,
    utc_now_iso,
)
from .provider_base import CliInteractionProvider, DogfoodInteractionProvider, expand_placeholders
from .safety import bind_process_identity, sanitize_untrusted_observation, sha256_file, verify_process_binding
from .visual_obs import analyze_screenshot, crop_target_region, match_template, ocr_image
from .windows_pointer import (
    INPUT_ORIGIN_UTAVO,
    OperatorInterruptMonitor,
    WindowsPointerController,
)
from .process_tree import collect_descendant_identities
from .provenance import get_process_creation_time
from .windows_uia import (
    DECLARED_GLOBAL_ACTIVATION,
    OPERATOR_AUTHORIZED_SYSTEM_ACTION,
    TARGET_LOCAL_INPUT,
    UNAUTHORIZED_GLOBAL_ACTION,
    _run_uia_ps,
    activate_owned_window,
    classify_shortcut_authority,
    discover_owned_windows_all,
    enumerate_windows_topology,
    probe_windows_uia,
    translate_chord_to_sendkeys,
)


def _capability_for_action(action: str, backend: str) -> str:
    if action in {"capture_screenshot"}:
        return "webview2_cdp.screenshot" if backend == "webview2_cdp" else "visual.screenshot"
    if action in {"observe_text", "observe_scrollback"}:
        return "webview2_cdp.dom_text" if backend == "webview2_cdp" else "visual.ocr"
    if action in {"type_text", "send_keys"}:
        return "input.keyboard"
    if action in {"click", "scroll", "select"}:
        return "webview2_cdp.dom" if backend == "webview2_cdp" else "input.mouse_or_uia"
    if action in {"observe_windows"}:
        return "window_topology_observation"
    if action in {"observe_pointer", "move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover"}:
        return "input.pointer"
    if action in {"focus", "resize_window", "minimize_window", "restore_window", "inspect_window", "discover_windows", "discover_hidden_windows", "activate_application", "close_application", "launch_application", "attach_application", "restart_application"}:
        return "window.lifecycle"
    if action in {"clipboard_read", "clipboard_write"}:
        return "clipboard.synthetic"
    if backend == "webview2_cdp":
        return "webview2_cdp.dom"
    return "uia.control"


class WindowsDesktopProvider(DogfoodInteractionProvider):
    name = "desktop"

    def __init__(self, runtime_provider: str = "native", backend: str = "auto") -> None:
        super().__init__(runtime_provider=runtime_provider)
        self.requested_backend = backend
        self.active_backend: str = backend
        self._cdp: Optional[LoopbackCdpClient] = None
        self._cdp_port: Optional[int] = None
        self._cdp_target_url: Optional[str] = None
        self._cdp_target_id: Optional[str] = None
        self._window_hwnd: Optional[int] = None
        self._window_title: Optional[str] = None
        self._uia_probe = probe_windows_uia()
        self._last_screenshot_path: Optional[Path] = None
        self._last_launch_params: Optional[Dict[str, Any]] = None
        self._allowed_pids: List[int] = []
        self._ulvo_session: Optional[UlvoExecutionSession] = None
        self._active_launch_lane: Optional[str] = None
        self._pointer = WindowsPointerController()
        self._operator_monitor: Optional[OperatorInterruptMonitor] = None

    @staticmethod
    def _resolve_ulvo_binary(explicit: Optional[str] = None) -> Optional[str]:
        candidates = [
            explicit,
            os.environ.get("ULVO_BIN"),
            shutil.which("ulvo"),
            str(Path.home() / "scoop" / "apps" / "ulvo" / "current" / "ulvo.exe"),
            str(Path.home() / "scoop" / "shims" / "ulvo.exe"),
        ]
        for c in candidates:
            if c and Path(c).is_file():
                return str(Path(c))
        return None

    def get_ulvo_session_id(self) -> Optional[str]:
        if self._ulvo_session is not None:
            return self._ulvo_session.session_id or self._ulvo_session.last_closed_session_id
        return None

    def preflight_scenario_capabilities(self, scenario: DogfoodScenario) -> Dict[str, Any]:
        """Target- and scenario-specific capability preflight (U-05)."""
        cap = self.capabilities()
        supported_set = set(cap.supported_actions)
        visual_ok = bool(cap.details.get("visual_observation_available", False))
        lane = scenario.execution.launch_lane.value if scenario.execution.launch_lane else (
            LaunchLane.ULVO_SOURCE_LAUNCH.value if scenario.execution.runtime_provider == "ulvo" else LaunchLane.DIRECT_NATIVE_LAUNCH.value
        )
        items: List[Dict[str, Any]] = []
        blocked_reasons: List[str] = []
        degraded_warnings: List[str] = []

        if not cap.available:
            msg = f"Windows interactive desktop/UIA unavailable: {self._uia_probe.get('reason', 'unknown')}"
            blocked_reasons.append(msg)
            items.append({"kind": "host", "id": "interactive_desktop", "status": CapabilityStatus.BLOCKED.value, "reason": msg})
        else:
            items.append({"kind": "host", "id": "interactive_desktop", "status": CapabilityStatus.VERIFIED_SUPPORTED.value})

        # Launch-lane specific checks
        if lane == LaunchLane.ULVO_SOURCE_LAUNCH.value:
            ulvo_bin = self._resolve_ulvo_binary(scenario.execution.ulvo_bin)
            proj_root_str = scenario.execution.ulvo_project_root or scenario.target.repository_path or scenario.target.working_dir
            proj_root = Path(proj_root_str) if proj_root_str else None
            if not ulvo_bin:
                msg = "ULVO_SOURCE_LAUNCH requires a resolvable ulvo executable (ulvo_bin, ULVO_BIN, or PATH)"
                blocked_reasons.append(msg)
                items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.BLOCKED.value, "reason": msg})
            elif proj_root is None or not (proj_root / ".ulvo" / "manifest.toml").is_file():
                msg = f"ULVO_SOURCE_LAUNCH requires .ulvo/manifest.toml under project root ({proj_root_str!r})"
                blocked_reasons.append(msg)
                items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.BLOCKED.value, "reason": msg})
            else:
                items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.VERIFIED_SUPPORTED.value, "ulvo_bin": ulvo_bin, "project_root": str(proj_root)})
        elif lane in {LaunchLane.FROZEN_PACKAGED_LAUNCH.value, LaunchLane.INSTALLED_APPLICATION_LAUNCH.value}:
            exe_str = scenario.target.executable
            if exe_str and "{" not in exe_str and not Path(exe_str).is_file():
                msg = f"{lane} executable not found: {exe_str}"
                blocked_reasons.append(msg)
                items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.BLOCKED.value, "reason": msg})
            else:
                items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.VERIFIED_SUPPORTED.value})
        else:
            items.append({"kind": "launch_lane", "id": lane, "status": CapabilityStatus.VERIFIED_SUPPORTED.value})

        # Step-by-step capability check
        all_steps = list(scenario.setup_steps) + list(scenario.steps)
        for st in all_steps:
            if st.action in HTTP_ONLY_ACTIONS or st.action not in supported_set:
                msg = f"Step '{st.id}' action '{st.action}' is unsupported by desktop provider"
                blocked_reasons.append(msg)
                items.append({"kind": "step", "id": st.id, "action": st.action, "status": CapabilityStatus.UNSUPPORTED.value, "reason": msg})
            elif st.action == "capture_screenshot" and not visual_ok:
                msg = f"Step '{st.id}' capture_screenshot degraded: pillow/numpy unavailable"
                if scenario.evidence.require_screenshots:
                    blocked_reasons.append(msg)
                    items.append({"kind": "step", "id": st.id, "action": st.action, "status": CapabilityStatus.BLOCKED.value, "reason": msg})
                else:
                    degraded_warnings.append(msg)
                    items.append({"kind": "step", "id": st.id, "action": st.action, "status": CapabilityStatus.DEGRADED.value, "reason": msg})
            elif st.action == "observe_scrollback":
                msg = "observe_scrollback inspects visible viewport only without target accessibility/logging"
                degraded_warnings.append(msg)
                items.append({"kind": "step", "id": st.id, "action": st.action, "status": CapabilityStatus.DEGRADED.value, "reason": msg})
            else:
                items.append({"kind": "step", "id": st.id, "action": st.action, "status": CapabilityStatus.VERIFIED_SUPPORTED.value})

        # Assertion capability check
        for a in scenario.assertions:
            if a.type in {"visual_diff_changed", "template_match"} and not visual_ok:
                msg = f"Assertion '{a.id}' ({a.type}) blocked: pillow/numpy unavailable"
                blocked_reasons.append(msg)
                items.append({"kind": "assertion", "id": a.id, "type": a.type, "status": CapabilityStatus.BLOCKED.value, "reason": msg})
            else:
                items.append({"kind": "assertion", "id": a.id, "type": a.type, "status": CapabilityStatus.VERIFIED_SUPPORTED.value})

        return {
            "provider": self.name,
            "launch_lane": lane,
            "backend": scenario.execution.desktop_backend,
            "allowed": len(blocked_reasons) == 0,
            "blocked_reasons": blocked_reasons,
            "degraded_warnings": degraded_warnings,
            "items": items,
        }

    def capabilities(self) -> ProviderCapabilityReport:
        uia_ok = bool(self._uia_probe.get("available", False))
        interactive = bool(self._uia_probe.get("interactive_desktop", False))
        available = (os.name == "nt") and (uia_ok or interactive)
        backends: List[str] = []
        if uia_ok:
            backends.append("uia")
        from . import visual_obs as _visual_obs
        visual_obs_available = (_visual_obs.Image is not None and _visual_obs.np is not None)
        if os.name == "nt":
            backends.append("webview2_cdp")
            if visual_obs_available:
                backends.append("visual_observation")
            backends.extend(["scoped_input", "terminal_observation"])
        supported = sorted(SUPPORTED_ACTIONS - HTTP_ONLY_ACTIONS) if available else []
        unsupported = sorted(HTTP_ONLY_ACTIONS) if available else sorted(SUPPORTED_ACTIONS)
        limitations = [
            "UIA supports native Win32/Tkinter/WPF/WinUI windows exposing UIAutomation patterns.",
            "Custom-rendered surfaces without AutomationPeer are observed via target-window PrintWindow screenshots and Windows.Media.Ocr (observation-only, not unquestionable ground truth).",
            "Complete offscreen scrollback extraction is unavailable without target accessibility/logging support; observe_text inspects the visible viewport.",
            "Scoped WebView2 CDP supports explicitly authorized Tauri/WebView2 apps launched with disposable user data.",
            "Does not bypass UAC, Session 0 isolation, or unrelated host windows.",
        ]
        if not visual_obs_available:
            limitations.append("Visual screenshot analysis, cropping, visual diff, and template matching require optional dependencies: install utavo[dogfood] (pillow, numpy).")
        if not available:
            limitations.append(f"Windows interactive desktop/UIA unavailable: {self._uia_probe.get('reason', 'unknown')}")
        return ProviderCapabilityReport(
            provider="desktop",
            available=available,
            backends=backends,
            supported_actions=supported,
            unsupported_actions=unsupported,
            limitations=limitations,
            details={
                "interactive_desktop": interactive,
                "uia_available": uia_ok,
                "webview2_cdp_supported": os.name == "nt",
                "visual_observation_available": visual_obs_available,
                "ocr_engine": "windows_media_ocr",
            },
        )

    def identity(self) -> ProviderIdentity:
        ident = super().identity()
        ident.interaction_backend = self.active_backend
        return ident

    def capture_state_snapshot(self, *, recording_level: str = "standard") -> Dict[str, Any]:
        snap: Dict[str, Any] = {
            "owned_pids": self.get_owned_pids(),
            "bound_pid": self._binding.pid if self._binding else None,
            "bound_hwnd": (self._window_hwnd or 0),
            "observation_boundary": "uia_visible_window_and_controls",
        }
        if not self._binding or self._verify_still_bound() is not None:
            snap["window_active"] = False
            return snap
        try:
            insp = _run_uia_ps({"op": "inspect_window", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0)}, timeout=6.0)
            if insp.get("ok"):
                snap["window_title"] = insp.get("window_title")
                snap["window_bounds"] = insp.get("bounds")
                snap["child_pids"] = insp.get("child_pids")
                snap["window_active"] = True
        except Exception:
            pass
        if recording_level == "diagnostic":
            try:
                enum = _run_uia_ps(
                    {"op": "enumerate_controls", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0), "max_controls": 40},
                    timeout=8.0,
                )
                if enum.get("ok"):
                    ctrls = enum.get("controls") or []
                    snap["control_count"] = len(ctrls)
                    named = {}
                    for c in ctrls:
                        aid = c.get("automation_id") or ""
                        cname = c.get("name") or ""
                        val = c.get("value")
                        if aid:
                            named[aid] = {"name": cname[:120], "type": c.get("control_type"), "value": str(val)[:160] if val is not None else None, "enabled": c.get("is_enabled")}
                    snap["key_controls"] = named
            except Exception:
                pass
            try:
                dlg = _run_uia_ps({"op": "detect_error_dialogs", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0)}, timeout=5.0)
                if dlg.get("ok"):
                    snap["visible_dialogs"] = dlg.get("dialogs") or []
            except Exception:
                pass
        return snap

    def _verify_still_bound(self) -> Optional[str]:
        if self._binding is None:
            return None
        ok, err = verify_process_binding(self._binding)
        return None if ok else (err or "Process binding lost")

    def _preflight_input_containment(
        self,
        *,
        action: str,
        require_foreground: bool = True,
        shortcut_authority: Optional[str] = None,
    ) -> tuple[bool, Optional[str], Optional[DogfoodVerdict], Dict[str, Any]]:
        """Fail-closed pre-dispatch containment gate returning structured input_dispatch_provenance."""
        dispatch_ts = utc_now_iso()
        allowed = sorted({int(p) for p in (self._allowed_pids or []) if int(p) > 0} | ({int(self._binding.pid)} if self._binding else set()))
        auth_target = {
            "pid": int(self._binding.pid) if self._binding else None,
            "hwnd": int(self._window_hwnd) if self._window_hwnd else None,
            "executable": self._binding.executable_path if self._binding else None,
            "creation_time": get_process_creation_time(int(self._binding.pid)) if self._binding else None,
            "allowed_pids": allowed,
        }
        fg_hwnd = 0
        fg_pid = 0
        fg_ctime = None
        hwnd_valid = True
        hwnd_visible = True
        hwnd_owner_pid = None
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            u = ctypes.windll.user32
            fg_hwnd = int(u.GetForegroundWindow() or 0)
            if fg_hwnd:
                p_v = wintypes.DWORD(0)
                u.GetWindowThreadProcessId(wintypes.HWND(fg_hwnd), ctypes.byref(p_v))
                fg_pid = int(p_v.value)
                fg_ctime = get_process_creation_time(fg_pid) if fg_pid else None
            if self._window_hwnd:
                hwnd_valid = bool(u.IsWindow(wintypes.HWND(int(self._window_hwnd))))
                hwnd_visible = bool(u.IsWindowVisible(wintypes.HWND(int(self._window_hwnd)))) if hwnd_valid else False
                if hwnd_valid:
                    wp = wintypes.DWORD(0)
                    u.GetWindowThreadProcessId(wintypes.HWND(int(self._window_hwnd)), ctypes.byref(wp))
                    hwnd_owner_pid = int(wp.value)

        prov: Dict[str, Any] = {
            "requested_action": action,
            "provenance_status": "PENDING",
            "authorized_target": auth_target,
            "intended_dispatch_target": {
                "hwnd": int(self._window_hwnd) if self._window_hwnd else None,
                "pid": hwnd_owner_pid,
                "creation_time": get_process_creation_time(hwnd_owner_pid) if hwnd_owner_pid else None,
            },
            "actual_dispatch_target": None,
            "foreground_hwnd_before": fg_hwnd,
            "foreground_pid_before": fg_pid,
            "foreground_creation_time_before": fg_ctime,
            "input_origin": INPUT_ORIGIN_UTAVO,
            "shortcut_authority": shortcut_authority,
            "dispatch_timestamp_utc": dispatch_ts,
            "completion_timestamp_utc": None,
            "cancellation_state": "CANCELLED" if self.is_cancelled() else "NONE",
            "focus_loss_event": False,
            "recovery_decision": "NONE",
            "observable_outcome": "PENDING",
        }

        if self.is_cancelled():
            prov["completion_timestamp_utc"] = utc_now_iso()
            prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
            prov["observable_outcome"] = "CANCELLED_BEFORE_DISPATCH"
            return False, "Input dispatch blocked: run is cancelled", DogfoodVerdict.CANCELLED, prov

        if self._operator_monitor is not None and self._operator_monitor.interrupted:
            self._pointer.release_all()
            prov["cancellation_state"] = "OPERATOR_INTERRUPTED"
            prov["input_origin"] = self._operator_monitor.interrupt_origin
            prov["completion_timestamp_utc"] = utc_now_iso()
            prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
            prov["observable_outcome"] = "OPERATOR_INTERRUPTED"
            return False, f"Input dispatch blocked: {self._operator_monitor.interrupt_reason or 'operator interruption'}", DogfoodVerdict.BLOCKED, prov

        if shortcut_authority == UNAUTHORIZED_GLOBAL_ACTION:
            prov["completion_timestamp_utc"] = utc_now_iso()
            prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
            prov["observable_outcome"] = "UNAUTHORIZED_GLOBAL_SHORTCUT_BLOCKED"
            return False, "Input dispatch blocked: unauthorized global/system shortcut", DogfoodVerdict.BLOCKED, prov

        berr = self._verify_still_bound()
        if berr:
            prov["completion_timestamp_utc"] = utc_now_iso()
            prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
            prov["observable_outcome"] = "TARGET_IDENTITY_DRIFT"
            return False, f"Input dispatch blocked: {berr}", DogfoodVerdict.FAILED, prov

        if os.name == "nt" and self._window_hwnd:
            if not hwnd_valid:
                prov["completion_timestamp_utc"] = utc_now_iso()
                prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
                prov["observable_outcome"] = "INVALID_TARGET_HWND"
                return False, f"Input dispatch blocked: target hwnd={self._window_hwnd} is no longer valid", DogfoodVerdict.BLOCKED, prov
            if hwnd_owner_pid is not None and allowed and hwnd_owner_pid not in allowed:
                prov["completion_timestamp_utc"] = utc_now_iso()
                prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
                prov["observable_outcome"] = "UNAUTHORIZED_HWND_OWNER"
                return False, f"Input dispatch blocked: target hwnd={self._window_hwnd} owned by unauthorized pid={hwnd_owner_pid}", DogfoodVerdict.BLOCKED, prov
            if not hwnd_visible:
                prov["completion_timestamp_utc"] = utc_now_iso()
                prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
                prov["observable_outcome"] = "TARGET_WINDOW_NOT_VISIBLE"
                return False, f"Input dispatch blocked: target hwnd={self._window_hwnd} is not visible", DogfoodVerdict.BLOCKED, prov

        if require_foreground and os.name == "nt" and allowed:
            if fg_pid not in allowed:
                self._pointer.release_all()
                prov["focus_loss_event"] = True
                prov["completion_timestamp_utc"] = utc_now_iso()
                prov["recovery_decision"] = "REQUIRES_VERIFIED_RECOVERY"
                prov["observable_outcome"] = "FOCUS_LOST_PRE_DISPATCH"
                return False, f"Fail-closed focus loss: foreground hwnd={fg_hwnd} belongs to unauthorized pid={fg_pid}, expected {allowed}", DogfoodVerdict.BLOCKED, prov

        return True, None, None, prov

    def _cdp_find_and_act(self, op: str, selector: Optional[DogfoodSelector], value: Optional[str] = None, *, timeout_s: float = 15.0) -> Dict[str, Any]:
        assert self._cdp is not None
        sel_json = json.dumps(selector.model_dump(mode="json") if selector else {})
        val_json = json.dumps(value)
        js = f"""
(() => {{
  const sel = {sel_json};
  const val = {val_json};
  const op = {json.dumps(op)};
  function matchEl(el) {{
    if (!el || el.offsetParent === null) return false;
    if (sel.css && !el.matches(sel.css)) return false;
    if (sel.role) {{
      const r = (el.getAttribute('role') || el.tagName.toLowerCase()).toLowerCase();
      const want = sel.role.toLowerCase();
      const ok = (r === want) || (want === 'button' && el.tagName === 'BUTTON') || (want === 'textbox' && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) || (want === 'combobox' && el.tagName === 'SELECT');
      if (!ok) return false;
    }}
    if (sel.automation_id) {{
      const aid = el.getAttribute('data-testid') || el.id || el.getAttribute('aria-label') || '';
      if (aid !== sel.automation_id) return false;
    }}
    const txt = (el.innerText || el.textContent || el.getAttribute('aria-label') || '').trim();
    if (sel.name && txt !== sel.name && el.getAttribute('aria-label') !== sel.name) return false;
    if (sel.text && !txt.includes(sel.text)) return false;
    return true;
  }}
  if (op === 'enumerate_controls') {{
    const els = Array.from(document.querySelectorAll('button, input, select, textarea, a, [role]')).slice(0, 200);
    const controls = els.map(e => ({{
      tag: e.tagName.toLowerCase(),
      role: e.getAttribute('role') || e.tagName.toLowerCase(),
      name: (e.innerText || e.getAttribute('aria-label') || e.id || '').trim().slice(0, 120),
      value: e.value !== undefined ? String(e.value) : null,
      disabled: !!e.disabled
    }}));
    return {{ ok: true, title: document.title, controls, visible_text: (document.body ? document.body.innerText : '').slice(0, 16000) }};
  }}
  if (op === 'detect_error_dialogs') {{
    const txt = document.body ? document.body.innerText : '';
    const alerts = Array.from(document.querySelectorAll('[role="alert"], .error, .alert-danger')).map(e => (e.innerText || '').trim()).filter(Boolean);
    return {{ ok: true, error_dialogs: alerts, has_error_text: /\\b(unhandled error|fatal|crash)\\b/i.test(txt) }};
  }}
  const all = Array.from(document.querySelectorAll('button, input, select, textarea, a, [role], *'));
  const matches = all.filter(matchEl);
  const idx = sel.index || 0;
  if (matches.length === 0 || idx >= matches.length) {{
    return {{ ok: false, error: 'DOM element not found matching selector' }};
  }}
  const el = matches[idx];
  if (op === 'read_control_state') {{
    return {{ ok: true, control: {{ tag: el.tagName.toLowerCase(), text: (el.innerText || '').trim(), value: el.value !== undefined ? String(el.value) : null, disabled: !!el.disabled }} }};
  }}
  if (op === 'activate_control' || op === 'click') {{
    el.scrollIntoView({{ block: 'center' }});
    el.click();
    return {{ ok: true, method: 'cdp_dom_click', control: {{ tag: el.tagName.toLowerCase(), text: (el.innerText || '').trim() }} }};
  }}
  if (op === 'enter_text' || op === 'type_text') {{
    el.focus();
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(el, val ?? '');
    else el.value = val ?? '';
    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return {{ ok: true, method: 'cdp_dom_value', value: String(el.value) }};
  }}
  if (op === 'select_option') {{
    el.value = val ?? '';
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return {{ ok: true, method: 'cdp_dom_select', value: String(el.value) }};
  }}
  return {{ ok: false, error: 'Unsupported CDP op: ' + op }};
}})()
"""
        try:
            res = self._cdp.evaluate(js, timeout=max(0.2, min(15.0, float(timeout_s))), cancel_event=self._cancel_event)
        except Exception as exc:
            return {"ok": False, "error": f"CDP evaluate failed ({type(exc).__name__}): {exc}"}
        return res if isinstance(res, dict) else {"ok": False, "error": f"Unexpected CDP result: {res!r}"}

    def capture_evidence(
        self,
        output_path: Path,
        step_id: str,
        timeout_s: float = 15.0,
        region: Optional[Dict[str, Any]] = None,
        prev_screenshot_path: Optional[Path] = None,
    ) -> Optional[Dict[str, Any]]:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        prev_p = prev_screenshot_path or self._last_screenshot_path

        if self.active_backend == "webview2_cdp" and self._cdp is not None and region is None:
            try:
                png_bytes = self._cdp.capture_screenshot_png(timeout=max(0.5, min(15.0, timeout_s)))
            except Exception as exc:
                return {"success": False, "degraded": False, "capture_method": "webview2_cdp_page_screenshot", "capture_scope": "webview2_content", "error": str(exc)}
            if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n") or len(png_bytes) < 64:
                return {"success": False, "degraded": False, "capture_method": "webview2_cdp_page_screenshot", "capture_scope": "webview2_content", "error": "Invalid or empty PNG from WebView2 CDP"}
            output_path.write_bytes(png_bytes)
            analysis = analyze_screenshot(output_path, prev_image_path=prev_p)
            if not analysis.get("valid", False):
                return {"success": False, "degraded": False, "capture_method": "webview2_cdp_page_screenshot", "capture_scope": "webview2_content", "error": analysis.get("error", "Blank screenshot")}
            self._last_screenshot_path = output_path
            self._last_observation.setdefault("screenshots", {})[step_id] = str(output_path)
            self._last_observation["last_screenshot"] = analysis
            from .provenance import get_process_creation_time
            owner_pid = self._binding.pid if self._binding else None
            proc_ctime = get_process_creation_time(int(owner_pid)) if owner_pid else None
            exe_sha = None
            if self._binding and self._binding.executable_path and Path(self._binding.executable_path).is_file():
                try:
                    exe_sha = sha256_file(Path(self._binding.executable_path))
                except Exception:
                    exe_sha = None
            return {
                "success": True,
                "degraded": False,
                "capture_method": "webview2_cdp_page_screenshot",
                "capture_scope": "webview2_content",
                "pid": owner_pid,
                "owner_pid": owner_pid,
                "hwnd": self._window_hwnd,
                "executable": self._binding.executable_path if self._binding else None,
                "target_executable_sha256": exe_sha,
                "process_creation_time": proc_ctime,
                "cdp_port": self._cdp_port,
                "cdp_target_url": self._cdp_target_url,
                "cdp_target_id": self._cdp_target_id,
                "window_id": str(self._window_hwnd) if self._window_hwnd else f"cdp:{self._cdp_port}",
                "window_title": self._window_title,
                "file_path": str(output_path),
                "size_bytes": len(png_bytes),
                "width": analysis.get("width", 0),
                "height": analysis.get("height", 0),
                "sha256": analysis.get("sha256", ""),
                "diff": analysis.get("diff"),
            }

        if self._binding is not None:
            raw_path = output_path if region is None else output_path.with_name(f"{output_path.stem}_full.png")
            r = _run_uia_ps(
                {
                    "op": "capture_screenshot",
                    "pid": self._binding.pid,
                    "allowed_pids": self._allowed_pids,
                    "hwnd": self._window_hwnd or 0,
                    "window_title_contains": self._window_title or "",
                    "output_path": str(raw_path),
                },
                timeout=max(0.5, min(15.0, timeout_s)),
            )
            if r.get("ok") and raw_path.is_file():
                hdr = raw_path.read_bytes()[:8]
                if not hdr.startswith(b"\x89PNG\r\n\x1a\n"):
                    return {"success": False, "degraded": False, "capture_method": str(r.get("capture_method", "win32_print_window")), "capture_scope": "target_window", "error": "Invalid PNG header"}
                scope = str(r.get("capture_scope", "target_window"))
                region_meta = None
                if region is not None:
                    crop_res = crop_target_region(raw_path, region, output_path)
                    try:
                        raw_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    if not crop_res.get("ok"):
                        return {"success": False, "degraded": False, "capture_method": "win32_print_window_region_crop", "capture_scope": "target_region", "error": crop_res.get("error", "Region crop failed")}
                    scope = "target_region"
                    region_meta = crop_res.get("region_pixels")

                analysis = analyze_screenshot(output_path, prev_image_path=prev_p)
                if not analysis.get("valid", False):
                    return {"success": False, "degraded": False, "capture_method": str(r.get("capture_method", "win32_print_window")), "capture_scope": scope, "error": analysis.get("error", "Blank screenshot")}
                self._last_screenshot_path = output_path
                self._last_observation.setdefault("screenshots", {})[step_id] = str(output_path)
                self._last_observation["last_screenshot"] = analysis
                exe_sha = None
                proc_ctime = None
                if self._binding.executable_path and Path(self._binding.executable_path).is_file():
                    try:
                        exe_sha = sha256_file(Path(self._binding.executable_path))
                    except Exception:
                        exe_sha = None
                from .provenance import get_process_creation_time
                proc_ctime = get_process_creation_time(int(r.get("owner_pid") or self._binding.pid))
                return {
                    "success": True,
                    "degraded": bool(r.get("degraded", False)),
                    "capture_method": "win32_print_window_region_crop" if region is not None else str(r.get("capture_method", "win32_print_window")),
                    "capture_scope": scope,
                    "pid": self._binding.pid,
                    "owner_pid": r.get("owner_pid") or self._binding.pid,
                    "hwnd": r.get("hwnd"),
                    "width": int(analysis.get("width", 0)),
                    "height": int(analysis.get("height", 0)),
                    "region": region_meta,
                    "window_bounds": r.get("bounds"),
                    "client_bounds": r.get("client_bounds"),
                    "dpi_scale": r.get("dpi_scale"),
                    "occlusion_state": r.get("occlusion_state"),
                    "executable": self._binding.executable_path,
                    "target_executable_sha256": exe_sha,
                    "process_creation_time": proc_ctime,
                    "window_id": str(r.get("hwnd", "")),
                    "window_title": str(r.get("title", "")),
                    "file_path": str(output_path),
                    "size_bytes": output_path.stat().st_size,
                    "sha256": analysis.get("sha256", ""),
                    "diff": analysis.get("diff"),
                }
            return {
                "success": False,
                "degraded": bool(r.get("degraded", False)),
                "capture_method": str(r.get("capture_method", "win32_print_window")),
                "capture_scope": "target_window",
                "hwnd": r.get("hwnd"),
                "width": int(r.get("width", 0) or 0),
                "height": int(r.get("height", 0) or 0),
                "error": str(r.get("error", "Screenshot capture failed")),
            }
        return None

    def collect_crash_and_dialog_events(self) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        if self._binding is None:
            return events
        if os.name == "nt":
            try:
                res = _run_uia_ps(
                    {
                        "op": "detect_error_dialogs",
                        "pid": self._binding.pid,
                        "allowed_pids": self._allowed_pids,
                        "hwnd": self._window_hwnd or 0,
                        "window_title_contains": self._window_title or "",
                    },
                    timeout=8.0,
                )
                for dlg in res.get("error_dialogs") or []:
                    events.append(
                        {
                            "kind": "owned_error_dialog",
                            "pid": dlg.get("pid") or self._binding.pid,
                            "hwnd": dlg.get("hwnd"),
                            "class_name": dlg.get("class_name"),
                            "title": dlg.get("title"),
                            "dialog_text": dlg.get("dialog_text"),
                            "target_executable": self._binding.executable_path,
                            "timestamp_utc": utc_now_iso(),
                        }
                    )
            except Exception:
                pass
        if self._launched_proc is not None:
            rc = self._launched_proc.poll()
            if rc is not None and rc != 0:
                events.append(
                    {
                        "kind": "unexpected_process_exit",
                        "pid": self._launched_proc.pid,
                        "exit_code": rc,
                        "target_executable": self._binding.executable_path,
                        "timestamp_utc": utc_now_iso(),
                    }
                )
        return events

    def close(
        self,
        *,
        close_owned_application: Optional[bool] = None,
        terminate_descendants: Optional[bool] = None,
    ) -> Dict[str, Any]:
        eff_close = self._close_owned_application if close_owned_application is None else bool(close_owned_application)
        eff_desc = self._terminate_descendants if terminate_descendants is None else bool(terminate_descendants)
        try:
            self._pointer.release_all()
        except Exception:
            pass
        if self._operator_monitor is not None:
            try:
                self._operator_monitor.stop()
            except Exception:
                pass
            self._operator_monitor = None
        if self._cdp is not None:
            self._cdp.close()
            self._cdp = None
        # CRITICAL: Only send graceful close_window when close_owned_application=True AND the bound PID is genuinely owned by UTAVO.
        _raw_bound_pid = getattr(self._binding, "pid", None) if self._binding is not None else None
        _bound_pid: Optional[int] = None
        if _raw_bound_pid is not None and not isinstance(_raw_bound_pid, (bool, float)):
            try:
                _cand_pid = int(_raw_bound_pid)
                if _cand_pid > 0:
                    _bound_pid = _cand_pid
            except (TypeError, ValueError):
                _bound_pid = None
        if (
            eff_close
            and _bound_pid is not None
            and self.is_pid_owned(_bound_pid)
            and self.active_backend in {"uia", "hybrid"}
        ):
            try:
                _run_uia_ps({"op": "close_window", "pid": _bound_pid, "hwnd": self._window_hwnd or 0, "window_title_contains": self._window_title or ""}, timeout=5.0)
                time.sleep(0.3)
            except Exception:
                pass
        res = super().close(
            close_owned_application=eff_close,
            terminate_descendants=eff_desc,
        )
        self._window_hwnd = None
        self._allowed_pids = []
        if self.active_backend == "webview2_cdp" and eff_close:
            time.sleep(0.5)
        if self._ulvo_session is not None:
            if not eff_close:
                sid_before = self._ulvo_session.session_id or self._ulvo_session.last_closed_session_id
                res["ulvo_session_id"] = sid_before
                res["ulvo_cleanup_verdict"] = "KEPT_ALIVE"
                res["ulvo_post_close_verified"] = False
                if res.get("cleanup_state") not in {CleanupState.CLEANUP_FAILED.value, CleanupState.CLEANUP_UNCONFIRMED.value}:
                    if res.get("kept_alive_pids"):
                        res["cleanup_state"] = CleanupState.KEPT_ALIVE.value
                    elif res.get("detached_pids"):
                        res["cleanup_state"] = CleanupState.DETACHED.value
            else:
                time.sleep(0.3)
                sid_before = self._ulvo_session.session_id or self._ulvo_session.last_closed_session_id
                ulvo_report = self._ulvo_session.close()
                res["ulvo_session_id"] = sid_before
                res["ulvo_close_report"] = ulvo_report
                res["ulvo_cleanup_verdict"] = (ulvo_report or {}).get("cleanup_verdict")
                res["ulvo_post_close_verified"] = (ulvo_report or {}).get("post_close_verified")
                if self._ulvo_session.cleanup_state != "CLEANUP_CONFIRMED":
                    res["cleanup_state"] = CleanupState.CLEANUP_UNCONFIRMED.value
                    err_txt = (ulvo_report or {}).get("error") or "ULVO session cleanup unconfirmed"
                    res["errors"].append(f"ULVO session close unconfirmed ({sid_before}): {err_txt}")
                else:
                    res["cleanup_state"] = (
                        CleanupState.CLEANUP_CONFIRMED.value
                        if (not res.get("residual_pids") and not res.get("errors"))
                        else CleanupState.CLEANUP_FAILED.value
                    )
        return res

    def _launch_internal(
        self,
        exe_path: Path,
        args: List[str],
        cwd: Path,
        env: Dict[str, str],
        backend: str,
        scenario: DogfoodScenario,
        disposable_dir: Path,
        title_hint: str,
        timeout_s: float,
    ) -> Dict[str, Any]:
        self.active_backend = backend
        if backend == "webview2_cdp":
            port = scenario.execution.cdp_port or find_free_loopback_port()
            self._cdp_port = port
            wv_data = disposable_dir / "webview2_userdata"
            wv_data.mkdir(parents=True, exist_ok=True)
            env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = f"--remote-debugging-port={port}"
            env["WEBVIEW2_USER_DATA_FOLDER"] = str(wv_data)

        lane = scenario.execution.launch_lane.value if scenario.execution.launch_lane else (
            LaunchLane.ULVO_SOURCE_LAUNCH.value if scenario.execution.runtime_provider == "ulvo" else LaunchLane.DIRECT_NATIVE_LAUNCH.value
        )
        self._active_launch_lane = lane
        ulvo_meta: Dict[str, Any] = {}

        if lane == LaunchLane.ULVO_SOURCE_LAUNCH.value:
            ulvo_bin = self._resolve_ulvo_binary(scenario.execution.ulvo_bin)
            if not ulvo_bin:
                return {"ok": False, "verdict": DogfoodVerdict.BLOCKED, "error": "ULVO_SOURCE_LAUNCH: ulvo executable not found"}
            proj_root_str = scenario.execution.ulvo_project_root or scenario.target.repository_path or str(cwd)
            proj_root = Path(proj_root_str)
            ulvo_ev = disposable_dir / "ulvo_session"
            ulvo_ev.mkdir(parents=True, exist_ok=True)
            ulvo_sess = UlvoExecutionSession(
                ulvo_bin=ulvo_bin,
                ulvo_env=env,
                project_root=proj_root,
                evidence_dir=ulvo_ev,
                timeout_seconds=min(timeout_s, 120.0),
            )
            try:
                sess_rec = ulvo_sess.start()
            except Exception as exc:
                return {"ok": False, "verdict": DogfoodVerdict.BLOCKED, "error": f"ULVO_SOURCE_LAUNCH session start failed: {exc}"}
            self._ulvo_session = ulvo_sess
            ulvo_meta = {
                "ulvo_session_id": ulvo_sess.session_id,
                "ulvo_runtime_executable": sess_rec.get("runtime_executable"),
                "ulvo_materialized_path": sess_rec.get("materialized_path"),
                "ulvo_project_root": str(proj_root),
            }
            target_cmd_exe = str(exe_path)
            if exe_path.name.lower() in {"python", "python.exe", "python3"}:
                mat_path = sess_rec.get("materialized_path")
                if mat_path:
                    cand_py = Path(mat_path) / "Scripts" / "python.exe"
                    if cand_py.is_file():
                        target_cmd_exe = str(cand_py)
                        ulvo_meta["ulvo_materialized_python"] = target_cmd_exe
                    else:
                        target_cmd_exe = "python"
                else:
                    target_cmd_exe = "python"
            launch_argv = ulvo_sess.build_session_exec_argv([target_cmd_exe, *args])
            handle = ManagedProcessHandle(launch_argv, cwd=cwd, env=env)
            self._managed_handles.append(handle)
            binding, bind_err = bind_process_identity(handle.pid, expected_executable=ulvo_bin)
        else:
            handle = ManagedProcessHandle([str(exe_path), *args], cwd=cwd, env=env)
            self._managed_handles.append(handle)
            binding, bind_err = bind_process_identity(
                handle.pid,
                expected_executable=str(exe_path),
                expected_sha256=scenario.target.executable_sha256,
            )
        if bind_err or binding is None:
            self.close()
            return {"ok": False, "verdict": DogfoodVerdict.FAILED, "error": bind_err or "Process identity verification failed"}
        self._binding = binding
        self._allowed_pids = [binding.pid]
        self.register_owned_pid(binding.pid, executable_path=binding.executable_path, role="root")
        launcher_pid = binding.pid
        launcher_exe = binding.executable_path
        launcher_sha = binding.executable_sha256
        child_pids: List[int] = []

        if backend == "webview2_cdp":
            ws_url, target_meta = wait_for_cdp_page_ws(
                self._cdp_port or 0,
                timeout=min(timeout_s, 25.0),
                cancel_event=self._cancel_event,
            )
            if not ws_url:
                return {"ok": False, "verdict": DogfoodVerdict.BLOCKED, "error": "WebView2 CDP endpoint did not become ready"}
            self._cdp = LoopbackCdpClient(ws_url, timeout=min(timeout_s, 20.0))
            self._window_title = str((target_meta or {}).get("title", ""))
            self._cdp_target_url = str((target_meta or {}).get("url", "")) or None
            self._cdp_target_id = str((target_meta or {}).get("id", "")) or None
            try:
                wres_cdp = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": title_hint}, timeout=5.0)
                cwins = wres_cdp.get("windows") or []
                if cwins:
                    self._window_hwnd = int(cwins[0].get("hwnd", 0) or 0) or None
                    if not self._window_title and cwins[0].get("title"):
                        self._window_title = str(cwins[0]["title"])
                    self._binding.window_handle = self._window_hwnd
                    self._binding.window_title = self._window_title
            except Exception:
                pass
            for desc in collect_descendant_identities([launcher_pid]):
                self.register_owned_pid(desc.pid, executable_path=desc.executable_path, creation_time=desc.creation_time, parent_pid=desc.parent_pid, role=desc.role)
                if desc.pid != launcher_pid and desc.pid not in child_pids:
                    child_pids.append(desc.pid)
                    if desc.pid not in self._allowed_pids:
                        self._allowed_pids.append(desc.pid)
        else:
            from .deadline import DeadlineBudget
            launch_budget = DeadlineBudget(min(timeout_s, 25.0 if lane == LaunchLane.ULVO_SOURCE_LAUNCH.value else 15.0))
            found_win = None
            while not launch_budget.is_expired():
                for d in collect_descendant_identities([launcher_pid]):
                    if d.pid not in self._allowed_pids:
                        self._allowed_pids.append(d.pid)
                        self.register_owned_pid(
                            d.pid,
                            executable_path=d.executable_path,
                            creation_time=d.creation_time,
                            parent_pid=d.parent_pid,
                            role=d.role,
                        )
                fast_scan = discover_owned_windows_all(self._allowed_pids, title_contains=title_hint)
                fast_vis = fast_scan.get("visible_windows") or []
                if fast_vis:
                    found_win = fast_vis[0]
                    break
                if not fast_scan.get("ok"):
                    probe_t = max(1.0, min(12.0, launch_budget.remaining()))
                    wres = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": title_hint}, timeout=probe_t)
                    wins = wres.get("windows") or []
                    if wins:
                        found_win = wins[0]
                        break
                # If hidden/tray launch is explicitly expected or activation_mode is declared,
                # break early once a hidden owned window is confirmed.
                if (fast_scan.get("hidden_windows") or []) and (
                    getattr(self, "_allow_hidden_launch", False) or scenario.target.activation_mode not in {None, "none"}
                ):
                    break
                if launch_budget.remaining() <= 0.25:
                    break
                time.sleep(0.2)
            if not found_win:
                for d in collect_descendant_identities([launcher_pid]):
                    if d.pid not in self._allowed_pids:
                        self._allowed_pids.append(d.pid)
                        self.register_owned_pid(
                            d.pid,
                            executable_path=d.executable_path,
                            creation_time=d.creation_time,
                            parent_pid=d.parent_pid,
                            role=d.role,
                        )
                hidden_scan = discover_owned_windows_all(self._allowed_pids, title_contains=title_hint)
                if hidden_scan.get("visible_windows"):
                    found_win = hidden_scan["visible_windows"][0]
                hidden_wins = hidden_scan.get("hidden_windows") or []
                act_mode = scenario.target.activation_mode
                activated_ok = found_win is not None
                if not found_win and act_mode == "window_show" and hidden_wins:
                    for hw in hidden_wins:
                        ares = activate_owned_window(int(hw["hwnd"]), self._allowed_pids)
                        if ares.get("ok"):
                            time.sleep(0.3)
                            wres2 = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": title_hint}, timeout=5.0)
                            wins2 = wres2.get("windows") or []
                            if wins2:
                                found_win = wins2[0]
                                activated_ok = True
                                break
                elif act_mode == "command" and scenario.target.activation_command:
                    act_cmd = [str(x) for x in scenario.target.activation_command]
                    act_h = ManagedProcessHandle(act_cmd, cwd=cwd, env=env)
                    self._managed_handles.append(act_h)
                    self.register_owned_pid(act_h.pid, role="activation_command")
                    time.sleep(0.5)
                    wres2 = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": scenario.target.activation_window_title_contains or title_hint}, timeout=min(8.0, scenario.target.activation_timeout_seconds))
                    wins2 = wres2.get("windows") or []
                    if wins2:
                        found_win = wins2[0]
                        activated_ok = True
                elif act_mode == "hotkey" and scenario.target.activation_hotkey:
                    auth_cls, auth_reason = classify_shortcut_authority(
                        scenario.target.activation_hotkey,
                        declared_activation_hotkey=scenario.target.activation_hotkey,
                    )
                    if auth_cls == DECLARED_GLOBAL_ACTIVATION:
                        sk = translate_chord_to_sendkeys(scenario.target.activation_hotkey)
                        _hk_cls, _hk_reason = classify_shortcut_authority(
                            scenario.target.activation_hotkey,
                            declared_activation_hotkey=scenario.target.activation_hotkey,
                            operator_authorized_system_actions=list(scenario.execution.operator_authorized_system_actions),
                        )
                        if _hk_cls not in {"UNAUTHORIZED_GLOBAL_ACTION", "SYNTAX_REJECTED"}:
                            _run_uia_ps({"op": "send_keys", "pid": handle.pid, "hwnd": 0, "sendkeys_expr": sk, "allow_global_activation": True}, timeout=min(5.0, max(0.5, launch_budget.remaining())))
                    time.sleep(0.6)
                    wres2 = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": scenario.target.activation_window_title_contains or title_hint}, timeout=min(8.0, scenario.target.activation_timeout_seconds))
                    wins2 = wres2.get("windows") or []
                    if wins2:
                        found_win = wins2[0]
                        activated_ok = True
                if not found_win and not activated_ok:
                    if getattr(self, "_allow_hidden_launch", False):
                        obs = {
                            "pid": self._binding.pid,
                            "executable_path": self._binding.executable_path,
                            "executable_sha256": self._binding.executable_sha256,
                            "launcher_pid": launcher_pid,
                            "child_pids": [p for p in self._allowed_pids if p != launcher_pid],
                            "window_hwnd": None,
                            "window_title": "",
                            "hidden_windows": hidden_wins,
                            "activation_required": True,
                            "backend": self.active_backend,
                            "launch_lane": lane,
                            **ulvo_meta,
                        }
                        self._last_observation.update(obs)
                        return {"ok": True, "observation": obs}
                    h_msg = f" (discovered {len(hidden_wins)} hidden/minimized owned window(s); declare activation_mode or use activate_application)" if hidden_wins else ""
                    return {"ok": False, "verdict": DogfoodVerdict.FAILED, "error": f"No visible application window discovered (UIA/Win32) for pid={handle.pid}{h_msg}"}
            self._window_hwnd = int(found_win.get("hwnd", 0))
            self._window_title = str(found_win.get("title", ""))
            discovered_pid = int(found_win.get("pid", 0) or 0)
            if discovered_pid > 0 and discovered_pid != self._binding.pid:
                child_binding, child_err = bind_process_identity(
                    discovered_pid,
                    window_handle=self._window_hwnd,
                    window_title=self._window_title,
                )
                if child_binding is not None:
                    desc_pids = {int(d.pid) for d in collect_descendant_identities([launcher_pid])}
                    is_causal_child = int(discovered_pid) in desc_pids
                    self._allowed_pids = list(dict.fromkeys([launcher_pid, discovered_pid]))
                    if is_causal_child:
                        child_pids.append(discovered_pid)
                        self.register_owned_pid(
                            discovered_pid,
                            executable_path=child_binding.executable_path,
                            creation_time=getattr(child_binding, "creation_time", None),
                            parent_pid=launcher_pid,
                            role="daemon_worker",
                            ownership="DAEMON_CREATED_WORKER",
                            termination_authorized=True,
                        )
                    else:
                        self.register_attached_pid(
                            discovered_pid,
                            executable_path=child_binding.executable_path,
                            creation_time=getattr(child_binding, "creation_time", None),
                            role="reused_window_owner",
                            ownership="REUSED_APPLICATION",
                        )
                    self._binding = child_binding
                else:
                    self.close()
                    return {"ok": False, "verdict": DogfoodVerdict.FAILED, "error": f"Unverified child window owner pid={discovered_pid}: {child_err or 'bind failed'}"}
            self._binding.window_handle = self._window_hwnd
            self._binding.window_title = self._window_title


        obs = {
            "pid": self._binding.pid,
            "executable_path": self._binding.executable_path,
            "executable_sha256": self._binding.executable_sha256,
            "launcher_pid": launcher_pid,
            "launcher_executable": launcher_exe,
            "launcher_executable_sha256": launcher_sha,
            "child_pids": child_pids,
            "window_hwnd": self._window_hwnd,
            "window_title": self._window_title,
            "backend": self.active_backend,
            "launch_lane": lane,
            **ulvo_meta,
        }
        self._last_observation.update(obs)
        return {"ok": True, "observation": obs}

    def execute_action(
        self,
        step: DogfoodStep,
        scenario: DogfoodScenario,
        variables: Dict[str, str],
        disposable_dir: Path,
        evidence_dir: Path,
        timeout_s: float,
    ) -> StepResult:
        t0 = time.monotonic()
        started = utc_now_iso()
        cap = _capability_for_action(step.action, self.active_backend)

        def _mk(verdict: DogfoodVerdict, obs: Optional[Dict[str, Any]] = None, err: Optional[str] = None, shot_id: Optional[str] = None) -> StepResult:
            return StepResult(
                step_id=step.id,
                action=step.action,
                phase=step.phase,
                verdict=verdict,
                provider=self.name,
                capability=cap,
                backend=self.active_backend,
                started_at=started,
                finished_at=utc_now_iso(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                observation=obs or {},
                error=err,
                screenshot_id=shot_id,
            )

        if self._cancelled:
            return _mk(DogfoodVerdict.CANCELLED)

        if step.action in {"run_command", "write_disposable_file"}:
            return CliInteractionProvider(runtime_provider=self.runtime_provider).execute_action(
                step, scenario, variables, disposable_dir, evidence_dir, timeout_s
            )
        if step.action == "sleep":
            interrupted = self.interruptible_sleep(min(float(step.params.get("seconds", 0.2)), timeout_s))
            return _mk(DogfoodVerdict.CANCELLED if interrupted else DogfoodVerdict.PASSED)
        if not self.capabilities().available:
            return _mk(DogfoodVerdict.BLOCKED, err="Windows desktop interaction is unavailable in this session")

        if step.action == "launch_application":
            exe = expand_placeholders(str(step.params.get("executable") or scenario.target.executable or ""), variables)
            if not exe:
                return _mk(DogfoodVerdict.ERROR, err="launch_application requires target.executable")
            exe_path = Path(exe)
            if not exe_path.is_file():
                resolved = shutil.which(exe)
                if resolved:
                    exe_path = Path(resolved)
                else:
                    return _mk(DogfoodVerdict.BLOCKED, err=f"Executable not found: {exe}")
            args = [expand_placeholders(str(a), variables) for a in (step.params.get("args") or scenario.target.args)]
            cwd = Path(expand_placeholders(str(step.params.get("cwd") or scenario.target.working_dir or disposable_dir), variables))
            cwd.mkdir(parents=True, exist_ok=True)
            env = dict(os.environ)
            for k, v in scenario.target.env.items():
                env[k] = expand_placeholders(str(v), variables)
            for k, v in (step.params.get("env") or {}).items():
                env[k] = expand_placeholders(str(v), variables)

            backend = scenario.execution.desktop_backend
            if backend in {"auto", "hybrid"}:
                backend = "webview2_cdp" if ("webview2" in str(step.params.get("backend", "")).lower() or exe_path.name.lower() in {"ulvo-desktop.exe", "utavo-desktop.exe"}) else "uia"
            if scenario.target.activation_args:
                args = list(args) + [expand_placeholders(str(a), variables) for a in scenario.target.activation_args]
            title_hint = step.params.get("window_title_contains") or scenario.target.window_title_contains or ""
            self._allow_hidden_launch = bool(step.params.get("allow_hidden_launch", False))
            self._last_launch_params = {"exe_path": exe_path, "args": args, "cwd": cwd, "env": env, "backend": backend, "title_hint": title_hint}
            lres = self._launch_internal(exe_path, args, cwd, env, backend, scenario, disposable_dir, title_hint, timeout_s)
            self._allow_hidden_launch = False
            if not lres.get("ok"):
                return _mk(lres.get("verdict", DogfoodVerdict.FAILED), err=lres.get("error"))
            return _mk(DogfoodVerdict.PASSED, obs=lres.get("observation"))

        if step.action == "restart_application":
            if not self._last_launch_params:
                return _mk(DogfoodVerdict.BLOCKED, err="restart_application requires a prior UTAVO-owned launch_application step; refusing to restart borrowed/attached process")
            if self._binding is not None and not self.is_pid_owned(int(self._binding.pid)):
                return _mk(DogfoodVerdict.BLOCKED, err=f"Refusing to restart non-owned/borrowed pid={self._binding.pid}")
            close_res = self.close(close_owned_application=True)
            if close_res.get("residual_pids"):
                return _mk(DogfoodVerdict.FAILED, obs=close_res, err=f"Residual PIDs remained after close: {close_res['residual_pids']}")
            time.sleep(float(step.params.get("delay_seconds", 0.3)))
            lp = self._last_launch_params
            lres = self._launch_internal(lp["exe_path"], lp["args"], lp["cwd"], lp["env"], lp["backend"], scenario, disposable_dir, lp["title_hint"], timeout_s)
            if not lres.get("ok"):
                return _mk(lres.get("verdict", DogfoodVerdict.FAILED), err=lres.get("error"))
            return _mk(DogfoodVerdict.PASSED, obs={"restarted": True, **lres.get("observation", {})})

        if step.action == "attach_application":
            pid = int(step.params.get("pid", 0))
            daemon_pid = int(step.params.get("daemon_pid", 0) or 0)
            raw_ownership = step.params.get("ownership")
            allowed_non_owned = {"PREEXISTING_ATTACHED", "REUSED_APPLICATION", "SHARED_WINDOW", "UNKNOWN"}
            if raw_ownership is None or str(raw_ownership).strip() == "":
                ownership_kind = "PREEXISTING_ATTACHED"
            else:
                ownership_kind = str(raw_ownership).strip()
                if ownership_kind not in allowed_non_owned:
                    return _mk(DogfoodVerdict.FAILED, err=f"Invalid non-owned attach ownership kind: {ownership_kind!r}; expected one of {sorted(allowed_non_owned)}")
            ok, msg = self.attach(
                pid,
                expected_exe=scenario.target.executable,
                expected_sha256=scenario.target.executable_sha256,
                ownership=ownership_kind,
                role="attached_target",
            )
            if not ok:
                return _mk(DogfoodVerdict.FAILED, err=msg)
            if daemon_pid > 0 and daemon_pid != pid:
                self.register_attached_pid(daemon_pid, role="resident_daemon", ownership="PREEXISTING_ATTACHED")
            self.active_backend = "uia"
            self._allowed_pids = list(dict.fromkeys([p for p in (pid, daemon_pid) if p > 0]))
            wres = _run_uia_ps({"op": "discover_windows", "pid": pid, "window_title_contains": scenario.target.window_title_contains or ""}, timeout=8.0)
            wins = wres.get("windows") or []
            if not wins:
                return _mk(DogfoodVerdict.FAILED, err=f"No matching window for attached pid={pid}")
            self._window_hwnd = int(wins[0].get("hwnd", 0))
            self._window_title = str(wins[0].get("title", ""))
            return _mk(
                DogfoodVerdict.PASSED,
                obs={
                    "pid": pid,
                    "daemon_pid": daemon_pid or None,
                    "ownership": ownership_kind,
                    "termination_authorized": False,
                    "window_hwnd": self._window_hwnd,
                    "window_title": self._window_title,
                },
            )

        drift_err = self._verify_still_bound()
        if drift_err:
            return _mk(DogfoodVerdict.FAILED, err=drift_err)

        if step.action == "discover_hidden_windows":
            owned = list(self.get_owned_pids())
            for d in collect_descendant_identities(owned):
                if d.pid not in owned:
                    owned.append(d.pid)
                    self.register_owned_pid(d.pid, executable_path=d.executable_path, creation_time=d.creation_time, role=d.role)
            self._allowed_pids = list(dict.fromkeys(list(self._allowed_pids) + owned))
            title_hint = str(step.params.get("window_title_contains") or scenario.target.activation_window_title_contains or scenario.target.window_title_contains or "")
            res = discover_owned_windows_all(self._allowed_pids, title_contains=title_hint)
            self._last_observation["hidden_window_discovery"] = res
            return _mk(DogfoodVerdict.PASSED if res.get("ok") else DogfoodVerdict.FAILED, obs=res, err=res.get("error"))

        if step.action == "activate_application":
            owned = list(self.get_owned_pids())
            for d in collect_descendant_identities(owned):
                if d.pid not in owned:
                    owned.append(d.pid)
                    self.register_owned_pid(d.pid, executable_path=d.executable_path, creation_time=d.creation_time, role=d.role)
            self._allowed_pids = list(dict.fromkeys(list(self._allowed_pids) + owned))
            mode = str(step.params.get("activation_mode") or scenario.target.activation_mode or "window_show")
            title_hint = str(step.params.get("window_title_contains") or scenario.target.activation_window_title_contains or scenario.target.window_title_contains or "")
            act_timeout = min(float(timeout_s), float(step.params.get("timeout_seconds") or scenario.target.activation_timeout_seconds or min(10.0, timeout_s)))
            act_detail: Dict[str, Any] = {"mode": mode, "allowed_pids": list(self._allowed_pids)}

            if mode == "none":
                return _mk(DogfoodVerdict.BLOCKED, obs=act_detail, err="Activation blocked: activation_mode='none'")
            elif mode in {"window_show", "auto"}:
                scan = discover_owned_windows_all(self._allowed_pids, title_contains=title_hint)
                act_detail["pre_scan"] = scan
                if scan.get("visible_windows"):
                    win = scan["visible_windows"][0]
                    self._window_hwnd = int(win["hwnd"])
                    self._window_title = str(win.get("title", ""))
                    if self._binding is not None:
                        self._binding.window_handle = self._window_hwnd
                        self._binding.window_title = self._window_title
                    act_detail["method"] = "already_visible"
                    act_detail["activated_window"] = win
                    self._last_observation.update({"window_hwnd": self._window_hwnd, "window_title": self._window_title})
                    return _mk(DogfoodVerdict.PASSED, obs=act_detail)
                hidden = scan.get("hidden_windows") or []
                target_hwnd = int(step.params.get("hwnd") or (hidden[0]["hwnd"] if hidden else 0))
                if not target_hwnd:
                    return _mk(DogfoodVerdict.FAILED, obs=act_detail, err="No owned hidden or visible window found to activate")
                ares = activate_owned_window(target_hwnd, self._allowed_pids)
                act_detail["activation_result"] = ares
                if not ares.get("ok"):
                    return _mk(DogfoodVerdict.FAILED, obs=act_detail, err=str(ares.get("error") or "Owned window activation failed"))
            elif mode == "command":
                cmd_raw = step.params.get("activation_command") or scenario.target.activation_command
                if not cmd_raw:
                    return _mk(DogfoodVerdict.ERROR, obs=act_detail, err="activation_mode='command' requires activation_command")
                act_cmd = [expand_placeholders(str(x), variables) for x in cmd_raw]
                cwd = Path(expand_placeholders(str(step.params.get("cwd") or scenario.target.working_dir or disposable_dir), variables))
                act_h = ManagedProcessHandle(act_cmd, cwd=cwd, env=dict(os.environ))
                self._managed_handles.append(act_h)
                self.register_owned_pid(act_h.pid, role="activation_command")
                act_detail["activation_command_pid"] = act_h.pid
            elif mode == "hotkey":
                chord = str(step.params.get("activation_hotkey") or scenario.target.activation_hotkey or "")
                if not chord:
                    return _mk(DogfoodVerdict.ERROR, obs=act_detail, err="activation_mode='hotkey' requires activation_hotkey")
                auth_cls, auth_reason = classify_shortcut_authority(
                    chord,
                    declared_activation_hotkey=scenario.target.activation_hotkey,
                )
                act_detail["shortcut_authority"] = auth_cls
                act_detail["shortcut_authority_reason"] = auth_reason
                if auth_cls != DECLARED_GLOBAL_ACTIVATION:
                    return _mk(DogfoodVerdict.BLOCKED, obs=act_detail, err=f"Activation hotkey '{chord}' not authorized ({auth_cls}: {auth_reason})")
                sk = translate_chord_to_sendkeys(chord)
                _hk2_cls, _hk2_reason = classify_shortcut_authority(
                    hk_chord,
                    declared_activation_hotkey=scenario.target.activation_hotkey,
                    operator_authorized_system_actions=list(scenario.execution.operator_authorized_system_actions),
                )
                if _hk2_cls in {"UNAUTHORIZED_GLOBAL_ACTION", "SYNTAX_REJECTED"}:
                    return _mk(DogfoodVerdict.FAILED, obs={"shortcut_authority": {"classification": _hk2_cls, "reason": _hk2_reason}}, err=f"{_hk2_cls}: {_hk2_reason}")
                hk_res = _run_uia_ps({"op": "send_keys", "pid": self._binding.pid if self._binding else 0, "hwnd": 0, "sendkeys_expr": sk, "allow_global_activation": True}, timeout=min(5.0, max(0.5, act_timeout)))
                act_detail["hotkey"] = chord
                act_detail["hotkey_result"] = hk_res
            else:
                return _mk(DogfoodVerdict.ERROR, obs=act_detail, err=f"Unsupported activation_mode: {mode}")

            deadline = time.monotonic() + max(0.5, act_timeout)
            found_vis = None
            while time.monotonic() < deadline:
                for d in collect_descendant_identities(self._allowed_pids):
                    if d.pid not in self._allowed_pids:
                        self._allowed_pids.append(d.pid)
                        self.register_owned_pid(d.pid, executable_path=d.executable_path, creation_time=d.creation_time, role=d.role)
                post_scan = discover_owned_windows_all(self._allowed_pids, title_contains=title_hint)
                vlist = post_scan.get("visible_windows") or []
                if vlist:
                    found_vis = vlist[0]
                    break
                time.sleep(0.2)
            if not found_vis:
                return _mk(DogfoodVerdict.FAILED, obs=act_detail, err=f"No visible owned window appeared within {act_timeout}s after activation")
            self._window_hwnd = int(found_vis["hwnd"])
            self._window_title = str(found_vis.get("title", ""))
            if self._binding is not None:
                self._binding.window_handle = self._window_hwnd
                self._binding.window_title = self._window_title
            act_detail["activated_window"] = found_vis
            self._last_observation.update({"window_hwnd": self._window_hwnd, "window_title": self._window_title})
            return _mk(DogfoodVerdict.PASSED, obs=act_detail)

        if step.action == "close_application":
            if self._binding is not None and not self.is_pid_owned(int(self._binding.pid)):
                return _mk(
                    DogfoodVerdict.BLOCKED,
                    obs={
                        "pid": int(self._binding.pid),
                        "owned": False,
                        "termination_authorized": False,
                        "cleanup_state": CleanupState.DETACHED.value,
                    },
                    err=f"Refusing to close borrowed/attached process pid={self._binding.pid} without ownership or termination authority",
                )
            res = self.close(close_owned_application=True)
            v = DogfoodVerdict.PASSED if not res["residual_pids"] and res.get("cleanup_state", "CLEANUP_CONFIRMED") == "CLEANUP_CONFIRMED" else DogfoodVerdict.FAILED
            return _mk(v, obs=res, err=None if v == DogfoodVerdict.PASSED else f"Residual PIDs: {res['residual_pids']} (state={res.get('cleanup_state')})")

        if step.action == "capture_screenshot":
            shot_path = evidence_dir / "screenshots" / f"{step.id}.png"
            region = step.params.get("region") or (step.selector.region if step.selector else None)
            prev_step = step.params.get("compare_to_step")
            prev_p = (evidence_dir / "screenshots" / f"{prev_step}.png") if prev_step else None
            meta = self.capture_evidence(shot_path, step.id, timeout_s=timeout_s, region=region, prev_screenshot_path=prev_p)
            if not meta or not meta.get("success", False):
                return _mk(DogfoodVerdict.FAILED, obs=meta or {}, err=str((meta or {}).get("error") or "Screenshot capture failed"))
            tpl = step.params.get("template_path")
            if tpl:
                meta["template_match"] = match_template(shot_path, Path(expand_placeholders(str(tpl), variables)), threshold=float(step.params.get("template_threshold", 0.85)))
            return _mk(DogfoodVerdict.PASSED, obs=meta, shot_id=step.id)

        if step.action == "wait_for_control_value":
            err_b = self._verify_still_bound()
            if err_b:
                return _mk(DogfoodVerdict.FAILED, err=err_b)
            contains = expand_placeholders(str(step.params.get("contains", "")), variables)
            not_contains = expand_placeholders(str(step.params.get("not_contains", "")), variables)
            poll_interval = float(step.params.get("poll_interval", 0.4))
            deadline = time.monotonic() + timeout_s
            last_text = ""
            last_r: Dict[str, Any] = {}
            while time.monotonic() < deadline and not self._cancelled:
                sel_dict = step.selector.model_dump(mode="json", exclude_none=True) if step.selector else {}
                last_r = _run_uia_ps(
                    {"op": "read_control_state", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0), "selector": sel_dict},
                    timeout=min(6.0, max(1.0, deadline - time.monotonic())),
                )
                ctrl = last_r.get("control") or {}
                last_text = f"{ctrl.get('name', '')} {ctrl.get('value', '')}".strip()
                ok_c = (not contains) or (contains.lower() in last_text.lower())
                ok_nc = (not not_contains) or (not_contains.lower() not in last_text.lower())
                if last_r.get("ok") and ok_c and ok_nc:
                    self._last_observation["control_text"] = last_text
                    return _mk(DogfoodVerdict.PASSED, obs={"control": ctrl, "matched_text": last_text, "contains": contains, "observation_boundary": "uia_control_polling"})
                time.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))
            return _mk(DogfoodVerdict.TIMEOUT, obs={"last_text": last_text, "contains": contains, "last_response": last_r}, err=f"Timed out waiting for control value containing {contains!r}; last={last_text!r}")

        if step.action == "observe_scrollback":
            err_b = self._verify_still_bound()
            if err_b:
                return _mk(DogfoodVerdict.FAILED, err=err_b)

            scroll_steps = int(step.params.get("scroll_steps", 4))
            scroll_amount = int(step.params.get("scroll_amount", 6))
            region = step.params.get("region")
            line_prefix = str(step.params.get("line_prefix", ""))
            shots_dir = evidence_dir / "screenshots"
            shots_dir.mkdir(parents=True, exist_ok=True)
            frames: List[Dict[str, Any]] = []
            seen_lines: List[str] = []
            seen_set: set[str] = set()
            found_ids: List[str] = []

            def _capture_and_ocr(tag: str) -> Dict[str, Any]:
                out_png = shots_dir / f"{step.id}_{tag}.png"
                meta = self.capture_evidence(out_png, f"{step.id}_{tag}") or {}
                ocr_target = out_png
                if region and out_png.is_file():
                    crop_png = shots_dir / f"{step.id}_{tag}_crop.png"
                    cr = crop_target_region(out_png, region, crop_png)
                    if cr.get("ok"):
                        ocr_target = crop_png
                ocr_res = ocr_image(ocr_target) if ocr_target.is_file() else {"ok": False, "text": "", "error": "missing_png"}
                raw_text = str(ocr_res.get("observed_text") or ocr_res.get("raw_text") or ocr_res.get("text") or "")
                norm_text = " ".join(raw_text.split())
                for ln in raw_text.splitlines():
                    clean_ln = ln.strip()
                    if clean_ln and clean_ln not in seen_set:
                        seen_set.add(clean_ln)
                        seen_lines.append(clean_ln)
                if line_prefix:
                    import re as _re
                    for m in _re.findall(_re.escape(line_prefix) + r"[A-Za-z0-9_-]+", raw_text):
                        if m not in found_ids:
                            found_ids.append(m)
                return {
                    "tag": tag,
                    "file_path": str(out_png),
                    "sha256": meta.get("sha256"),
                    "ocr_ok": bool(ocr_res.get("ok")),
                    "raw_ocr_text": raw_text,
                    "normalized_text": norm_text,
                }

            init_frame = _capture_and_ocr("initial")
            frames.append(init_frame)
            for i in range(1, scroll_steps + 1):
                _run_uia_ps(
                    {"op": "scroll", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0), "direction": "up", "amount": scroll_amount, "mode": "wheel"},
                    timeout=6.0,
                )
                time.sleep(0.25)
                frames.append(_capture_and_ocr(f"up_{i:02d}"))
            for i in range(1, scroll_steps + 1):
                _run_uia_ps(
                    {"op": "scroll", "pid": self._binding.pid, "hwnd": (self._window_hwnd or 0), "direction": "down", "amount": scroll_amount, "mode": "wheel"},
                    timeout=6.0,
                )
                time.sleep(0.2)
            final_frame = _capture_and_ocr("returned_latest")
            frames.append(final_frame)

            up_hashes = {f.get("sha256") for f in frames[1:-1] if f.get("sha256")}
            scroll_up_changed = bool(up_hashes and any(h != init_frame.get("sha256") for h in up_hashes))
            combined_ocr = "\n".join(f.get("raw_ocr_text", "") for f in frames)
            obs_payload = {
                "scrollback_frames": frames,
                "observed_lines": seen_lines,
                "line_ids_found": found_ids,
                "scroll_up_changed_view": scroll_up_changed,
                "scroll_down_restored_latest": final_frame.get("sha256") == init_frame.get("sha256") or bool(final_frame.get("raw_ocr_text")),
                "combined_ocr_text": combined_ocr,
                "raw_ocr_text": combined_ocr,
                "normalized_text": " ".join(combined_ocr.split()),
                "terminal_classification": "OUTPUT_OBSERVED" if seen_lines else "OUTPUT_INCONCLUSIVE",
                "observation_boundary": "visible_region_scroll_reconstruction",
            }
            self._last_observation.update(obs_payload)
            return _mk(DogfoodVerdict.PASSED, obs=obs_payload)

        if step.action == "observe_text":
            if self.active_backend == "webview2_cdp" and self._cdp is not None:
                r = self._cdp_find_and_act("enumerate_controls", step.selector)
                txt = str(r.get("visible_text", ""))
                self._last_observation["visible_text"] = sanitize_untrusted_observation(txt)
                return _mk(DogfoodVerdict.PASSED if r.get("ok") else DogfoodVerdict.FAILED, obs={"extraction_mode": "exact_dom", "observed_text": txt, "ok": r.get("ok")}, err=r.get("error"))
            region = step.params.get("region") or (step.selector.region if step.selector else None)
            if region is None and step.selector is not None and not step.selector.is_empty():
                fres = _run_uia_ps({"op": "find_control", "pid": self._binding.pid if self._binding else 0, "hwnd": self._window_hwnd or 0, "selector": step.selector.model_dump(mode="json")}, timeout=min(10.0, timeout_s))
                ctrls = fres.get("controls") or []
                if ctrls and ctrls[0].get("rel_bounds"):
                    region = ctrls[0]["rel_bounds"]
            shot_path = evidence_dir / "screenshots" / f"{step.id}_ocr.png"
            meta = self.capture_evidence(shot_path, f"{step.id}_ocr", timeout_s=timeout_s, region=region)
            if not meta or not meta.get("success", False):
                return _mk(DogfoodVerdict.FAILED, obs=meta or {}, err=str((meta or {}).get("error") or "Screenshot for observe_text failed"))
            ocr_res = ocr_image(shot_path, language=str(step.params.get("language", "en-US")), upscale=float(step.params.get("upscale", 2.0)), timeout=min(15.0, timeout_s))
            if not ocr_res.get("ok"):
                return _mk(DogfoodVerdict.FAILED, obs={"screenshot": meta, "ocr": ocr_res}, err=str(ocr_res.get("error") or "OCR failed"))
            raw_obs_txt = str(ocr_res.get("observed_text", ""))
            excl = step.params.get("exclude_prompt_text")
            excl_list = [excl] if isinstance(excl, str) and excl else (list(excl) if isinstance(excl, list) else [])
            filtered_txt = raw_obs_txt
            for ex in excl_list:
                ex_s = expand_placeholders(str(ex), variables).strip()
                if ex_s:
                    filtered_txt = re.sub(re.escape(ex_s), "", filtered_txt, flags=re.IGNORECASE)
            self._last_observation["ocr_text"] = sanitize_untrusted_observation(filtered_txt)
            self._last_observation["raw_ocr_text"] = sanitize_untrusted_observation(raw_obs_txt)
            self._last_observation["last_ocr"] = ocr_res
            return _mk(
                DogfoodVerdict.PASSED,
                obs={
                    "extraction_mode": "ocr_visible_viewport",
                    "observation_source": "ocr_visible_viewport",
                    "target_pid": self._binding.pid if self._binding else None,
                    "target_hwnd": self._window_hwnd,
                    "region": region,
                    "observation_only": True,
                    "observed_text": filtered_txt,
                    "raw_observed_text": raw_obs_txt,
                    "excluded_prompt_fragments": excl_list,
                    "word_count": ocr_res.get("word_count", 0),
                    "line_count": ocr_res.get("line_count", 0),
                    "lines": ocr_res.get("lines", []),
                    "limitations": ocr_res.get("limitations", []),
                    "screenshot": meta,
                },
                shot_id=f"{step.id}_ocr",
            )

        if step.action == "observe_pointer":
            allowed = set(int(p) for p in (self._allowed_pids or []))
            if self._binding:
                allowed.add(int(self._binding.pid))
            obs = self._pointer.observe_pointer(hwnd=int(self._window_hwnd or 0), authorized_pids=allowed)
            obs["pointer_provenance"] = {
                "step_id": step.id,
                "requested_operation": "observe_pointer",
                "input_origin": obs.get("input_origin"),
                "before_pointer_pos": obs.get("pointer_pos"),
                "after_pointer_pos": obs.get("pointer_pos"),
                "target_hwnd": int(self._window_hwnd or 0),
                "target_pid": self._binding.pid if self._binding else None,
                "held_state_after": obs.get("held_state"),
                "cancellation_state": "NONE",
            }
            self._last_observation["pointer"] = obs
            return _mk(DogfoodVerdict.PASSED, obs=obs)

        _native_pointer_op = None
        if step.action in {"move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover"}:
            _native_pointer_op = step.action
        elif step.action == "click" and (
            step.params.get("native_pointer")
            or ("x" in step.params and "y" in step.params)
            or step.params.get("coordinate_space")
            or str(step.params.get("button", "left")).lower() in {"right", "middle"}
        ):
            _native_pointer_op = "click"
        elif step.action == "scroll" and (
            step.params.get("native_pointer")
            or ("dx" in step.params or "dy" in step.params)
            or ("x" in step.params and "y" in step.params)
            or step.params.get("coordinate_space")
        ):
            _native_pointer_op = "scroll"

        if _native_pointer_op is not None:
            if self._binding is None:
                return _mk(DogfoodVerdict.BLOCKED, err=f"No bound target process for {_native_pointer_op}")
            if self._operator_monitor is None:
                self._operator_monitor = OperatorInterruptMonitor()
            if not self._operator_monitor.is_ready():
                mon_ok = self._operator_monitor.start(timeout=1.0)
                if not mon_ok and not bool(step.params.get("allow_without_operator_monitor", False)):
                    mon_st = self._operator_monitor.status()
                    return _mk(
                        DogfoodVerdict.BLOCKED,
                        obs={
                            "dispatch_mode": "physical_pointer",
                            "capability_limitation": "OPERATOR_INTERRUPT_MONITOR_UNAVAILABLE",
                            "operator_monitor_status": mon_st,
                        },
                        err=f"Operator interruption monitor unavailable for {_native_pointer_op}: {mon_st.get('unavailable_reason') or 'hook initialization failed'}",
                    )
            berr = self._verify_still_bound()
            if berr:
                return _mk(DogfoodVerdict.FAILED, err=berr)
            allowed = set(int(p) for p in (self._allowed_pids or []))
            allowed.add(int(self._binding.pid))
            hwnd = int(step.params.get("hwnd") or self._window_hwnd or 0)
            if not hwnd:
                return _mk(DogfoodVerdict.FAILED, err=f"No target HWND available for {_native_pointer_op}")
            before_shot = None
            after_shot = None
            if bool(step.params.get("capture_before_after", False)) and evidence_dir is not None:
                try:
                    bs = evidence_dir / f"{step.id}_before.png"
                    r_bs = self.capture_evidence(bs)
                    if r_bs.get("ok"):
                        before_shot = {"file_path": str(bs), "sha256": r_bs.get("sha256"), "capture_scope": r_bs.get("capture_scope", "target_window"), "target_hwnd": hwnd, "target_pid": self._binding.pid}
                except Exception:
                    pass
            dx_val = int(step.params.get("dx", 0))
            dy_val = int(step.params.get("dy", 0))
            if _native_pointer_op == "scroll" and dx_val == 0 and dy_val == 0:
                direction = str(step.params.get("direction", "down")).lower()
                amt = int(step.params.get("amount", 3))
                if direction == "up":
                    dy_val = abs(amt)
                elif direction == "down":
                    dy_val = -abs(amt)
                elif direction == "left":
                    dx_val = -abs(amt)
                elif direction == "right":
                    dx_val = abs(amt)
            ok_ptr_pre, err_ptr_pre, v_ptr_pre, ptr_input_prov = self._preflight_input_containment(
                action=step.action,
                require_foreground=bool(step.params.get("require_foreground", True)),
                shortcut_authority=None,
            )
            if not ok_ptr_pre:
                return _mk(
                    v_ptr_pre or DogfoodVerdict.BLOCKED,
                    obs={
                        "ok": False,
                        "dispatch_mode": "physical_pointer",
                        "focus_blocked": (v_ptr_pre == DogfoodVerdict.BLOCKED),
                        "input_dispatch_provenance": ptr_input_prov,
                    },
                    err=err_ptr_pre,
                )
            pres = self._pointer.execute_pointer_operation(
                operation=_native_pointer_op,
                hwnd=hwnd,
                authorized_pids=allowed,
                x=step.params.get("x"),
                y=step.params.get("y"),
                end_x=step.params.get("end_x"),
                end_y=step.params.get("end_y"),
                coordinate_space=str(step.params.get("coordinate_space", "client_relative")),
                button=str(step.params.get("button", "right" if _native_pointer_op == "right_click" else "left")),
                dx=dx_val,
                dy=dy_val,
                smooth=bool(step.params.get("smooth", False)),
                steps=int(step.params.get("steps", 8)),
                step_delay_ms=int(step.params.get("step_delay_ms", 10)),
                dwell_ms=int(step.params.get("dwell_ms", 150)),
                click_delay_ms=int(step.params.get("click_delay_ms", 40)),
                require_foreground=bool(step.params.get("require_foreground", True)),
                check_occlusion=bool(step.params.get("check_occlusion", True)),
                expected_window_rect=step.params.get("expected_window_rect"),
                binding_check=self._verify_still_bound,
                is_cancelled=self.is_cancelled,
                operator_monitor=self._operator_monitor,
            )
            if bool(step.params.get("capture_before_after", False)) and evidence_dir is not None:
                try:
                    as_p = evidence_dir / f"{step.id}_after.png"
                    r_as = self.capture_evidence(as_p)
                    if r_as.get("ok"):
                        after_shot = {"file_path": str(as_p), "sha256": r_as.get("sha256"), "capture_scope": r_as.get("capture_scope", "target_window"), "target_hwnd": hwnd, "target_pid": self._binding.pid}
                except Exception:
                    pass
            tf = pres.get("coordinate_transform") or {}
            vis_changed = (
                before_shot is not None
                and after_shot is not None
                and before_shot.get("sha256") != after_shot.get("sha256")
            ) if (before_shot and after_shot) else None
            cstate = str(pres.get("cancellation_state") or "NONE")
            dresult = str(
                pres.get("dispatch_result")
                or ("DISPATCHED" if pres.get("ok") else (cstate if cstate != "NONE" else "FAILED"))
            )
            prov = {
                "run_id": str(variables.get("run_id") or ""),
                "step_id": step.id,
                "action": step.action,
                "requested_operation": _native_pointer_op,
                "dispatch_mode": "physical_pointer",
                "target_executable": self._binding.executable_path,
                "target_exe": self._binding.executable_path,
                "target_pid": int(self._binding.pid),
                "target_hwnd": int(hwnd),
                "input_origin": pres.get("input_origin", INPUT_ORIGIN_UTAVO),
                "dw_extra_info_tag": pres.get("dw_extra_info_tag"),
                "requested_coordinates": tf.get("requested") if isinstance(tf, dict) else {"x": step.params.get("x"), "y": step.params.get("y")},
                "resolved_physical_screen": tf.get("resolved_physical") if isinstance(tf, dict) else None,
                "coordinate_space": (tf.get("coordinate_space") if isinstance(tf, dict) else None) or str(step.params.get("coordinate_space", "client_relative")),
                "coordinate_transform": pres.get("coordinate_transform"),
                "end_coordinate_transform": pres.get("end_coordinate_transform"),
                "before_pointer_pos": pres.get("before_pointer_pos"),
                "after_pointer_pos": pres.get("after_pointer_pos"),
                "dispatched_events": pres.get("dispatched_events"),
                "trajectory": pres.get("trajectory"),
                "dispatch_result": dresult,
                "observed_effect": {
                    "visual_changed": vis_changed,
                    "after_pointer_pos": pres.get("after_pointer_pos"),
                    "dispatched_events_count": len(pres.get("dispatched_events") or []),
                },
                "dispatch_timestamp_utc": pres.get("dispatch_timestamp_utc"),
                "completion_timestamp_utc": pres.get("completion_timestamp_utc"),
                "cancellation_state": cstate,
                "interruption_reason": pres.get("interruption_reason"),
                "operator_monitor_status": self._operator_monitor.status() if self._operator_monitor is not None else None,
                "before_screenshot": before_shot,
                "after_screenshot": after_shot,
                "held_state_after": pres.get("held_state_after"),
                "cleanup_release": pres.get("cleanup_release"),
                "visual_changed": vis_changed,
            }
            # Populate canonical input_dispatch_provenance from real dispatch/completion state
            ptr_input_prov["dispatch_timestamp_utc"] = pres.get("dispatch_timestamp_utc") or ptr_input_prov.get("dispatch_timestamp_utc")
            ptr_input_prov["completion_timestamp_utc"] = pres.get("completion_timestamp_utc") or utc_now_iso()
            ptr_input_prov["input_origin"] = pres.get("input_origin", INPUT_ORIGIN_UTAVO)
            ptr_input_prov["cancellation_state"] = cstate
            if os.name == "nt":
                import ctypes
                from ctypes import wintypes
                _u32 = ctypes.windll.user32
                _post_hwnd = int(_u32.GetForegroundWindow() or 0)
                _post_pid = 0
                if _post_hwnd:
                    _pv = wintypes.DWORD(0)
                    _u32.GetWindowThreadProcessId(wintypes.HWND(_post_hwnd), ctypes.byref(_pv))
                    _post_pid = int(_pv.value)
                if _post_hwnd or _post_pid:
                    ptr_input_prov["actual_dispatch_target"] = {
                        "hwnd": _post_hwnd if _post_hwnd else None,
                        "pid": _post_pid if _post_pid else None,
                        "creation_time": get_process_creation_time(_post_pid) if _post_pid else None,
                    }
            _p_act = ptr_input_prov.get("actual_dispatch_target") or {}
            _p_act_pid = _p_act.get("pid")
            _p_auth_pids = (ptr_input_prov.get("authorized_target") or {}).get("allowed_pids") or []
            if cstate in {"CANCELLED", "OPERATOR_INTERRUPTED"}:
                ptr_input_prov["recovery_decision"] = "ABORTED_FAIL_CLOSED"
                ptr_input_prov["observable_outcome"] = cstate
                ptr_input_prov["provenance_status"] = "VERIFIED" if ptr_input_prov.get("actual_dispatch_target") else "UNKNOWN"
            elif pres.get("ok"):
                if _p_act_pid is not None and _p_auth_pids and int(_p_act_pid) not in {int(p) for p in _p_auth_pids}:
                    ptr_input_prov["focus_loss_event"] = True
                    ptr_input_prov["recovery_decision"] = "ABORT_UNAUTHORIZED_DISPATCH"
                    ptr_input_prov["observable_outcome"] = "UNAUTHORIZED_DISPATCH_TARGET"
                    ptr_input_prov["provenance_status"] = "CONTRADICTORY"
                    pres["ok"] = False
                    pres["error"] = f"Fail-closed pointer containment: post-dispatch pid={_p_act_pid} not in authorized_pids={_p_auth_pids}"
                else:
                    ptr_input_prov["observable_outcome"] = "DISPATCHED_TO_AUTHORIZED_TARGET"
                    ptr_input_prov["provenance_status"] = "VERIFIED" if ptr_input_prov.get("actual_dispatch_target") else "UNKNOWN"
            else:
                ptr_input_prov["observable_outcome"] = "DISPATCH_FAILED"
                ptr_input_prov["provenance_status"] = "UNKNOWN"
            pres["dispatch_mode"] = "physical_pointer"
            pres["pointer_provenance"] = prov
            pres["input_dispatch_provenance"] = ptr_input_prov
            self._last_observation["pointer"] = pres
            if pres.get("cancellation_state") in {"CANCELLED", "OPERATOR_INTERRUPTED"}:
                return _mk(DogfoodVerdict.CANCELLED, obs=pres, err=str(pres.get("error") or "Pointer action interrupted"))
            if not pres.get("ok"):
                return _mk(DogfoodVerdict.FAILED, obs=pres, err=str(pres.get("error") or f"{_native_pointer_op} failed"))
            return _mk(DogfoodVerdict.PASSED, obs=pres)

        if step.action == "observe_windows":
            allowed = list(self._allowed_pids or [])
            if self._binding and self._binding.pid not in allowed:
                allowed.append(self._binding.pid)
            topo = enumerate_windows_topology(
                allowed_pids=allowed,
                include_foreign=bool(step.params.get("include_foreign", False)),
            )
            self._last_observation["window_topology"] = topo
            if not topo.get("ok"):
                return _mk(DogfoodVerdict.BLOCKED, obs=topo, err=str(topo.get("error", "observe_windows failed")))
            return _mk(DogfoodVerdict.PASSED, obs=topo)

        if step.action == "wait_for_state":
            poll_file = expand_placeholders(str(step.params.get("file_path", "")), variables)
            poll_json = expand_placeholders(str(step.params.get("json_path", "")), variables)
            if poll_file or poll_json:
                poll_interval = max(0.05, min(2.0, float(step.params.get("poll_interval_seconds", 0.15))))
                deadline = time.monotonic() + timeout_s
                polls = 0
                last_val = None
                while True:
                    if self._cancelled:
                        return _mk(DogfoodVerdict.CANCELLED, err="Cancelled during wait_for_state")
                    polls += 1
                    if poll_json:
                        jp = Path(poll_json)
                        if jp.is_file():
                            try:
                                data = json.loads(jp.read_text(encoding="utf-8-sig"))
                                field = str(step.params.get("field", ""))
                                cur = data
                                for part in [x for x in field.split(".") if x]:
                                    cur = cur[part] if isinstance(cur, dict) else cur[int(part)]
                                last_val = cur
                                if "expected" not in step.params or cur == step.params.get("expected"):
                                    return _mk(DogfoodVerdict.PASSED, obs={"matched": True, "json_path": str(jp), "field": field, "actual": cur, "polls": polls})
                            except Exception:
                                pass
                    elif poll_file:
                        fp = Path(poll_file)
                        if fp.exists():
                            return _mk(DogfoodVerdict.PASSED, obs={"matched": True, "file_path": str(fp), "polls": polls})
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return _mk(DogfoodVerdict.TIMEOUT, obs={"matched": False, "polls": polls, "last_value": last_val}, err="Timed out waiting for file/json state")
                    time.sleep(min(poll_interval, rem))
            want_text = expand_placeholders(str(step.params.get("visible_text_contains", step.value or "")), variables)
            forbid_text = expand_placeholders(str(step.params.get("visible_text_not_contains", "")), variables)
            want_ocr = expand_placeholders(str(step.params.get("ocr_text_contains", "")), variables)
            forbid_ocr = expand_placeholders(str(step.params.get("ocr_text_not_contains", "")), variables)
            any_of_ocr = [expand_placeholders(str(x), variables) for x in (step.params.get("any_of_ocr") or []) if str(x).strip()]
            any_of_text = [expand_placeholders(str(x), variables) for x in (step.params.get("any_of_text") or []) if str(x).strip()]
            excl_raw = step.params.get("exclude_prompt_text")
            excl_list = [expand_placeholders(str(excl_raw), variables)] if isinstance(excl_raw, str) and excl_raw else ([expand_placeholders(str(x), variables) for x in excl_raw if str(x).strip()] if isinstance(excl_raw, list) else [])
            stable_for_s = float(step.params.get("stable_for_seconds", 0.0) or 0.0)
            poll_interval_s = float(step.params.get("poll_interval", 0.25) or 0.25)
            deadline = time.monotonic() + timeout_s
            last_text = ""
            last_ocr = ""
            matched_since: Optional[float] = None
            polls = 0
            while True:
                if self._cancelled:
                    return _mk(DogfoodVerdict.CANCELLED, err="Cancelled during wait_for_state")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                polls += 1
                if want_ocr or forbid_ocr or any_of_ocr:
                    shot_p = evidence_dir / "screenshots" / f"{step.id}_wait.png"
                    meta = self.capture_evidence(shot_p, f"{step.id}_wait", timeout_s=min(10.0, max(0.5, rem)), region=step.params.get("region"))
                    if meta and meta.get("success"):
                        ores = ocr_image(shot_p, timeout=min(10.0, max(0.5, rem)))
                        raw_ocr = str(ores.get("observed_text", ""))
                        filt_ocr = raw_ocr
                        for ex_s in excl_list:
                            if ex_s.strip():
                                filt_ocr = re.sub(re.escape(ex_s.strip()), "", filt_ocr, flags=re.IGNORECASE)
                        last_ocr = filt_ocr
                        norm_ocr = " ".join(filt_ocr.lower().replace("_", " ").split())
                        ok_w = (not want_ocr) or (" ".join(want_ocr.lower().replace("_", " ").split()) in norm_ocr) or (want_ocr in filt_ocr)
                        ok_f = (not forbid_ocr) or ((" ".join(forbid_ocr.lower().replace("_", " ").split()) not in norm_ocr) and (forbid_ocr not in filt_ocr))
                        ok_any = (not any_of_ocr) or any((" ".join(cand.lower().replace("_", " ").split()) in norm_ocr) or (cand in filt_ocr) for cand in any_of_ocr)
                        if ores.get("ok") and ok_w and ok_f and ok_any:
                            now_m = time.monotonic()
                            if matched_since is None:
                                matched_since = now_m
                            if (now_m - matched_since) >= stable_for_s:
                                self._last_observation["ocr_text"] = sanitize_untrusted_observation(filt_ocr)
                                return _mk(
                                    DogfoodVerdict.PASSED,
                                    obs={
                                        "matched": True,
                                        "polls": polls,
                                        "extraction_mode": "ocr_visible_viewport",
                                        "observation_source": "ocr_visible_viewport",
                                        "target_pid": self._binding.pid if self._binding else None,
                                        "target_hwnd": self._window_hwnd,
                                        "observed_text": filt_ocr,
                                        "raw_observed_text": raw_ocr,
                                        "lifecycle_state": "terminal_matched",
                                    },
                                    shot_id=f"{step.id}_wait",
                                )
                        else:
                            matched_since = None
                else:
                    if self.active_backend == "webview2_cdp" and self._cdp is not None:
                        r = self._cdp_find_and_act("enumerate_controls", None)
                    else:
                        r = _run_uia_ps({"op": "enumerate_controls", "pid": self._binding.pid if self._binding else 0, "hwnd": self._window_hwnd or 0, "window_title_contains": self._window_title or ""}, timeout=min(10.0, max(0.2, rem)))
                    raw_text = str(r.get("visible_text", ""))
                    filt_text = raw_text
                    for ex_s in excl_list:
                        if ex_s.strip():
                            filt_text = re.sub(re.escape(ex_s.strip()), "", filt_text, flags=re.IGNORECASE)
                    last_text = filt_text
                    ok_want = (not want_text) or (want_text in filt_text)
                    ok_forbid = (not forbid_text) or (forbid_text not in filt_text)
                    ok_any = (not any_of_text) or any(cand in filt_text for cand in any_of_text)
                    if r.get("ok") and ok_want and ok_forbid and ok_any:
                        now_m = time.monotonic()
                        if matched_since is None:
                            matched_since = now_m
                        if (now_m - matched_since) >= stable_for_s:
                            self._last_observation["visible_text"] = sanitize_untrusted_observation(filt_text)
                            self._last_observation["controls"] = r.get("controls", [])
                            return _mk(
                                DogfoodVerdict.PASSED,
                                obs={
                                    "matched": True,
                                    "polls": polls,
                                    "observation_source": "uia_control_tree",
                                    "target_pid": self._binding.pid if self._binding else None,
                                    "target_hwnd": self._window_hwnd,
                                    "visible_text": sanitize_untrusted_observation(filt_text),
                                    "lifecycle_state": "terminal_matched",
                                },
                            )
                    else:
                        matched_since = None
                rem_after = deadline - time.monotonic()
                if rem_after <= 0:
                    break
                time.sleep(min(poll_interval_s, rem_after))
            return _mk(DogfoodVerdict.TIMEOUT, obs={"visible_text": sanitize_untrusted_observation(last_text), "ocr_text": sanitize_untrusted_observation(last_ocr), "polls": polls, "lifecycle_state": "timed_out"}, err=f"Timed out waiting for state")

        eff_op = "activate_control" if step.action == "navigate_view" else step.action
        val = expand_placeholders(str(step.value), variables) if step.value is not None else None
        if self.active_backend == "webview2_cdp" and self._cdp is not None and eff_op in {"enumerate_controls", "detect_error_dialogs", "read_control_state", "activate_control", "click", "enter_text", "type_text", "select_option"}:
            r = self._cdp_find_and_act(eff_op, step.selector, val, timeout_s=timeout_s)
        else:
            payload: Dict[str, Any] = {
                "op": eff_op,
                "pid": self._binding.pid if self._binding else 0,
                "allowed_pids": self._allowed_pids,
                "hwnd": self._window_hwnd or 0,
                "window_title_contains": (step.selector.window_title if step.selector and step.selector.window_title else (self._window_title or "")),
                "selector": step.selector.model_dump(mode="json") if step.selector else {},
                "value": val,
                "bring_to_front": bool(step.params.get("bring_to_front", False)),
                "restore_if_minimized": bool(step.params.get("restore_if_minimized", False)),
            }
            input_prov: Optional[Dict[str, Any]] = None
            shortcut_auth: Optional[str] = None
            if eff_op == "send_keys":
                keys_raw = val if val is not None else str(step.params.get("keys", ""))
                auth_sys = set(step.params.get("operator_authorized_system_actions") or [])
                shortcut_auth, auth_reason = classify_shortcut_authority(
                    keys_raw,
                    declared_activation_hotkey=None,
                    operator_authorized_system_actions=auth_sys,
                )
                if shortcut_auth == UNAUTHORIZED_GLOBAL_ACTION:
                    _ok_c, _err_c, _v_c, input_prov = self._preflight_input_containment(
                        action=eff_op,
                        require_foreground=False,
                        shortcut_authority=shortcut_auth,
                    )
                    return _mk(
                        DogfoodVerdict.BLOCKED,
                        obs={"ok": False, "focus_blocked": True, "shortcut_authority": shortcut_auth, "reason": auth_reason, "input_dispatch_provenance": input_prov},
                        err=f"Blocked unauthorized global shortcut '{keys_raw}': {auth_reason}",
                    )
                try:
                    payload["sendkeys_expr"] = translate_chord_to_sendkeys(keys_raw)
                except ValueError as exc:
                    return _mk(DogfoodVerdict.ERROR, err=str(exc))
                payload["repeat"] = int(step.params.get("repeat", 1))
            elif eff_op == "type_text":
                payload["clear_first"] = bool(step.params.get("clear_first", False))
                payload["submit"] = bool(step.params.get("submit", False))
                if "chunk_size" in step.params:
                    payload["chunk_size"] = int(step.params["chunk_size"])
                if "char_delay_ms" in step.params:
                    payload["char_delay_ms"] = int(step.params["char_delay_ms"])
            elif eff_op == "click":
                payload["force_mouse"] = bool(step.params.get("force_mouse", False))
                if "rel_x" in step.params and "rel_y" in step.params:
                    payload["rel_x"] = int(step.params["rel_x"])
                    payload["rel_y"] = int(step.params["rel_y"])
                elif step.selector and step.selector.rel_x is not None and step.selector.rel_y is not None:
                    payload["rel_x"] = int(step.selector.rel_x)
                    payload["rel_y"] = int(step.selector.rel_y)
            elif eff_op == "scroll":
                payload["direction"] = str(step.params.get("direction", "down"))
                payload["amount"] = int(step.params.get("amount", 3))
                payload["mode"] = str(step.params.get("mode", "wheel"))
            elif eff_op == "select":
                payload["start_x"] = int(step.params.get("start_x", 20))
                payload["start_y"] = int(step.params.get("start_y", 20))
                payload["end_x"] = int(step.params.get("end_x", 200))
                payload["end_y"] = int(step.params.get("end_y", 20))
            elif eff_op == "resize_window":
                payload["width"] = int(step.params.get("width", 1000))
                payload["height"] = int(step.params.get("height", 700))

            # Stage 2: Mandatory fail-closed input containment validation (separate from payload construction)
            if eff_op in {"type_text", "send_keys", "scroll", "select", "click", "enter_text", "select_option", "activate_control"}:
                req_fg = eff_op in {"type_text", "send_keys", "scroll", "select"} or (
                    eff_op == "click" and bool(payload.get("force_mouse") or ("rel_x" in payload))
                )
                if payload.get("bring_to_front"):
                    req_fg = False
                ok_c, err_c, v_c, input_prov = self._preflight_input_containment(
                    action=eff_op,
                    require_foreground=req_fg,
                    shortcut_authority=shortcut_auth,
                )
                if not ok_c:
                    return _mk(
                        v_c or DogfoodVerdict.BLOCKED,
                        obs={"ok": False, "focus_blocked": (v_c == DogfoodVerdict.BLOCKED), "input_dispatch_provenance": input_prov},
                        err=err_c,
                    )

            if self._window_hwnd and int(self._window_hwnd) > 0:
                _prov_root = int(self._window_hwnd)
                _caller_root = payload.get("authorized_root_hwnd")
                if _caller_root is not None:
                    try:
                        if isinstance(_caller_root, bool) or int(_caller_root) != _prov_root:
                            return _mk(
                                DogfoodVerdict.FAILED,
                                obs={"reason_code": "UNAUTHORIZED_WINDOW_SCOPE", "pre_dispatch_rejected": True},
                                err=f"Caller-supplied authorized_root_hwnd={_caller_root!r} does not match provider-authorized window {_prov_root}",
                            )
                    except (TypeError, ValueError):
                        return _mk(
                            DogfoodVerdict.FAILED,
                            obs={"reason_code": "UNAUTHORIZED_WINDOW_SCOPE", "pre_dispatch_rejected": True},
                            err=f"Invalid caller-supplied authorized_root_hwnd={_caller_root!r}",
                        )
                payload["authorized_root_hwnd"] = _prov_root
            if self._operator_monitor is not None:
                with self._operator_monitor.suppress_injected_uia_input():
                    r = _run_uia_ps(payload, timeout=timeout_s)
            else:
                r = _run_uia_ps(payload, timeout=timeout_s)
            if input_prov is not None:
                input_prov["completion_timestamp_utc"] = utc_now_iso()
                dispatch_channel = str(r.get("dispatch_channel") or "")
                method_name = str(r.get("method") or "")
                is_uia_control_dispatch = (
                    dispatch_channel in {"uia_pattern", "win32_message"}
                    or method_name in {"InvokePattern", "SelectionItemPattern", "TogglePattern", "Win32_BM_CLICK", "ValuePattern", "Win32_WM_SETTEXT"}
                )
                if is_uia_control_dispatch:
                    obs_pid = r.get("uia_target_pid")
                    obs_hwnd = r.get("uia_target_hwnd")
                    target_source = "uia_element_identity"
                else:
                    obs_hwnd = r.get("foreground_hwnd")
                    obs_pid = r.get("foreground_pid")
                    target_source = "foreground_window_identity"
                if obs_pid is not None or obs_hwnd is not None:
                    obs_pid_i = int(obs_pid) if obs_pid else None
                    _ctrl_hwnd = r.get("control_hwnd")
                    _root_hwnd = r.get("root_hwnd")
                    _raw_anc = r.get("ancestor_hwnds")
                    _anc_hwnds = []
                    if isinstance(_raw_anc, list):
                        for _ah in _raw_anc:
                            try:
                                _ahi = int(_ah)
                                if _ahi > 0 and _ahi not in _anc_hwnds:
                                    _anc_hwnds.append(_ahi)
                            except (TypeError, ValueError):
                                pass
                    input_prov["actual_dispatch_target"] = {
                        "hwnd": int(obs_hwnd) if obs_hwnd else None,
                        "pid": obs_pid_i,
                        "creation_time": get_process_creation_time(obs_pid_i) if obs_pid_i else None,
                        "dispatch_channel": dispatch_channel or ("uia_pattern" if is_uia_control_dispatch else "foreground_input"),
                        "identity_source": target_source,
                        "control_hwnd": int(_ctrl_hwnd) if _ctrl_hwnd else None,
                        "windowless_element": bool(r.get("windowless_element", False)),
                        "root_hwnd": int(_root_hwnd) if _root_hwnd else None,
                        "ancestor_hwnds": _anc_hwnds,
                    }
                # M07: Never fabricate or copy stale pre-dispatch identity into actual_dispatch_target.
                if r.get("focus_lost") or r.get("focus_blocked"):
                    input_prov["focus_loss_event"] = True
                    input_prov["recovery_decision"] = "REQUIRES_VERIFIED_RECOVERY"
                    input_prov["observable_outcome"] = "FOCUS_LOST_DURING_DISPATCH"
                    input_prov["provenance_status"] = "CONTRADICTORY"
                elif r.get("ok"):
                    _act_t = input_prov.get("actual_dispatch_target") or {}
                    _act_pid = _act_t.get("pid")
                    _auth_pids = (input_prov.get("authorized_target") or {}).get("allowed_pids") or []
                    if _act_pid is None:
                        input_prov["observable_outcome"] = "UNVERIFIED_DISPATCH_TARGET"
                        input_prov["provenance_status"] = "UNKNOWN"
                    elif _auth_pids and int(_act_pid) not in {int(p) for p in _auth_pids}:
                        input_prov["focus_loss_event"] = True
                        input_prov["recovery_decision"] = "ABORT_UNAUTHORIZED_DISPATCH"
                        input_prov["observable_outcome"] = "UNAUTHORIZED_DISPATCH_TARGET"
                        input_prov["provenance_status"] = "CONTRADICTORY"
                        r["ok"] = False
                        r["focus_blocked"] = True
                        r["error"] = f"Fail-closed containment: actual dispatch pid={_act_pid} not in authorized_pids={_auth_pids}"
                    else:
                        input_prov["observable_outcome"] = "DISPATCHED_TO_AUTHORIZED_TARGET"
                        input_prov["provenance_status"] = "VERIFIED"
                else:
                    input_prov["observable_outcome"] = "DISPATCH_FAILED"
                    input_prov["provenance_status"] = "UNKNOWN"
                r["input_dispatch_provenance"] = input_prov

        if r.get("visible_text") is not None:
            self._last_observation["visible_text"] = sanitize_untrusted_observation(str(r.get("visible_text", "")))
        if r.get("controls") is not None:
            self._last_observation["controls"] = r.get("controls")
        if r.get("windows") is not None:
            self._last_observation["windows"] = r.get("windows")
        if r.get("control") is not None:
            self._last_observation["last_control"] = r.get("control")
        if eff_op == "clipboard_read" and r.get("ok"):
            self._last_observation["clipboard_text"] = str(r.get("text", ""))
        if eff_op in {"inspect_window", "resize_window", "restore_window", "minimize_window"} and r.get("ok"):
            if r.get("bounds"):
                self._last_observation["window_bounds"] = r.get("bounds")
            if r.get("before_bounds"):
                self._last_observation["before_window_bounds"] = r.get("before_bounds")
            if r.get("child_pids") is not None:
                self._last_observation["child_pids"] = r.get("child_pids")

        if r.get("focus_blocked"):
            verdict = DogfoodVerdict.BLOCKED
        elif r.get("timeout"):
            verdict = DogfoodVerdict.TIMEOUT
        elif r.get("ok"):
            verdict = DogfoodVerdict.PASSED
        else:
            verdict = DogfoodVerdict.FAILED
        return _mk(verdict, obs=r, err=None if r.get("ok") else str(r.get("error", "Desktop action failed")))
