"""Windows Desktop interaction provider (UIA + Win32 + Scoped WebView2 CDP)."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..execution.process_control import ManagedProcessHandle
from .cdp_client import LoopbackCdpClient, find_free_loopback_port, wait_for_cdp_page_ws
from .models import (
    DogfoodScenario,
    DogfoodSelector,
    DogfoodStep,
    DogfoodVerdict,
    HTTP_ONLY_ACTIONS,
    ProviderCapabilityReport,
    ProviderIdentity,
    SUPPORTED_ACTIONS,
    StepResult,
    utc_now_iso,
)
from .provider_base import CliInteractionProvider, DogfoodInteractionProvider, expand_placeholders
from .safety import bind_process_identity, sanitize_untrusted_observation, sha256_file, verify_process_binding
from .windows_uia import _run_uia_ps, probe_windows_uia


class WindowsDesktopProvider(DogfoodInteractionProvider):
    name = "desktop"

    def __init__(self, runtime_provider: str = "native", backend: str = "auto") -> None:
        super().__init__(runtime_provider=runtime_provider)
        self.requested_backend = backend
        self.active_backend: str = backend
        self._cdp: Optional[LoopbackCdpClient] = None
        self._cdp_port: Optional[int] = None
        self._window_hwnd: Optional[int] = None
        self._window_title: Optional[str] = None
        self._uia_probe = probe_windows_uia()

    def capabilities(self) -> ProviderCapabilityReport:
        uia_ok = bool(self._uia_probe.get("available", False))
        interactive = bool(self._uia_probe.get("interactive_desktop", False))
        available = (os.name == "nt") and (uia_ok or interactive)
        backends: List[str] = []
        if uia_ok:
            backends.append("uia")
        if os.name == "nt":
            backends.append("webview2_cdp")
        supported = sorted(SUPPORTED_ACTIONS - HTTP_ONLY_ACTIONS) if available else []
        unsupported = sorted(HTTP_ONLY_ACTIONS) if available else sorted(SUPPORTED_ACTIONS)
        limitations = [
            "UIA supports native Win32/Tkinter/WPF/WinUI windows exposing UIAutomation patterns.",
            "Scoped WebView2 CDP supports explicitly authorized Tauri/WebView2 apps launched with disposable user data.",
            "Does not bypass UAC, Session 0 isolation, or unrelated host windows.",
        ]
        if not available:
            limitations.append(f"Windows interactive desktop/UIA unavailable: {self._uia_probe.get('reason', 'unknown')}")
        return ProviderCapabilityReport(
            provider="desktop",
            available=available,
            backends=backends,
            supported_actions=supported,
            unsupported_actions=unsupported,
            limitations=limitations,
            details={"interactive_desktop": interactive, "uia_available": uia_ok, "webview2_cdp_supported": os.name == "nt"},
        )

    def identity(self) -> ProviderIdentity:
        ident = super().identity()
        ident.interaction_backend = self.active_backend
        return ident

    def _verify_still_bound(self) -> Optional[str]:
        if self._binding is None:
            return None
        ok, err = verify_process_binding(self._binding)
        return None if ok else (err or "Process binding lost")

    def _cdp_find_and_act(self, op: str, selector: Optional[DogfoodSelector], value: Optional[str] = None) -> Dict[str, Any]:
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
    const alerts = Array.from(document.querySelectorAll('[role="alert"], .error, .alert-error')).map(e => (e.innerText || '').trim()).filter(Boolean);
    return {{ ok: true, error_dialogs: alerts, has_error_text: /fatal error|unhandled exception/i.test(txt) }};
  }}
  const candidates = sel.css ? Array.from(document.querySelectorAll(sel.css)) : Array.from(document.querySelectorAll('button, input, select, textarea, a, [role], h1, h2, h3, span, div, p, label'));
  const matches = candidates.filter(matchEl);
  const idx = sel.index || 0;
  if (!matches.length || idx >= matches.length) {{
    return {{ ok: false, error: 'Control not found in WebView2 DOM', match_count: matches.length }};
  }}
  const target = matches[idx];
  if (op === 'read_control_state') {{
    return {{ ok: true, control: {{ tag: target.tagName.toLowerCase(), text: (target.innerText || '').trim(), value: target.value !== undefined ? String(target.value) : null, disabled: !!target.disabled }} }};
  }}
  if (op === 'activate_control') {{
    target.click();
    return {{ ok: true, method: 'dom_click', text: (target.innerText || '').trim() }};
  }}
  if (op === 'enter_text') {{
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set || Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')?.set;
    if (setter) setter.call(target, val); else target.value = val;
    target.dispatchEvent(new Event('input', {{ bubbles: true }}));
    target.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return {{ ok: true, method: 'dom_input', value: target.value }};
  }}
  if (op === 'select_option') {{
    target.value = val;
    target.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return {{ ok: true, method: 'dom_select', value: target.value }};
  }}
  return {{ ok: false, error: 'Unknown CDP op ' + op }};
}})()
"""
        res = self._cdp.eval_js(js)
        return res if isinstance(res, dict) else {"ok": False, "error": f"Unexpected CDP result: {res!r}"}

    def capture_evidence(self, output_path: Path, step_id: str, timeout_s: float = 15.0) -> Optional[Dict[str, Any]]:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if self.active_backend == "webview2_cdp" and self._cdp is not None:
            try:
                png_bytes = self._cdp.capture_screenshot_png(timeout=max(0.5, min(15.0, timeout_s)))
            except Exception as exc:
                return {"success": False, "degraded": False, "capture_method": "webview2_cdp_page_screenshot", "capture_scope": "webview2_content", "error": str(exc)}
            if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n") or len(png_bytes) < 64:
                return {"success": False, "degraded": False, "capture_method": "webview2_cdp_page_screenshot", "capture_scope": "webview2_content", "error": "Invalid or empty PNG from WebView2 CDP"}
            output_path.write_bytes(png_bytes)
            return {
                "success": True,
                "degraded": False,
                "capture_method": "webview2_cdp_page_screenshot",
                "capture_scope": "webview2_content",
                "pid": self._binding.pid if self._binding else None,
                "hwnd": self._window_hwnd,
                "executable": self._binding.executable_path if self._binding else None,
                "window_id": str(self._window_hwnd) if self._window_hwnd else f"cdp:{self._cdp_port}",
                "window_title": self._window_title,
                "file_path": str(output_path),
                "size_bytes": len(png_bytes),
                "sha256": sha256_file(output_path) or "",
            }
        if self._binding is not None:
            r = _run_uia_ps({"op": "capture_screenshot", "pid": self._binding.pid, "hwnd": self._window_hwnd or 0, "window_title_contains": self._window_title or "", "output_path": str(output_path)}, timeout=max(0.5, min(15.0, timeout_s)))
            if r.get("ok") and output_path.is_file():
                hdr = output_path.read_bytes()[:8]
                if not hdr.startswith(b"\x89PNG\r\n\x1a\n"):
                    return {"success": False, "degraded": False, "capture_method": str(r.get("capture_method", "win32_print_window")), "capture_scope": "target_window", "error": "Invalid PNG header"}
                return {
                    "success": True,
                    "degraded": bool(r.get("degraded", False)),
                    "capture_method": str(r.get("capture_method", "win32_print_window")),
                    "capture_scope": str(r.get("capture_scope", "target_window")),
                    "pid": self._binding.pid,
                    "hwnd": r.get("hwnd"),
                    "width": int(r.get("width", 0) or 0),
                    "height": int(r.get("height", 0) or 0),
                    "executable": self._binding.executable_path,
                    "window_id": str(r.get("hwnd", "")),
                    "window_title": str(r.get("title", "")),
                    "file_path": str(output_path),
                    "size_bytes": output_path.stat().st_size,
                    "sha256": sha256_file(output_path) or "",
                }
            return {
                "success": False,
                "degraded": bool(r.get("degraded", False)),
                "capture_method": str(r.get("capture_method", "win32_print_window")),
                "capture_scope": str(r.get("capture_scope", "target_window")),
                "hwnd": r.get("hwnd"),
                "width": int(r.get("width", 0) or 0),
                "height": int(r.get("height", 0) or 0),
                "error": str(r.get("error", "Screenshot capture failed")),
            }
        return None

    def close(self) -> Dict[str, Any]:
        if self._cdp is not None:
            self._cdp.close()
            self._cdp = None
        if self._binding is not None and self.active_backend == "uia":
            try:
                _run_uia_ps({"op": "close_window", "pid": self._binding.pid, "hwnd": self._window_hwnd or 0, "window_title_contains": self._window_title or ""}, timeout=5.0)
                time.sleep(0.3)
            except Exception:
                pass
        res = super().close()
        if self.active_backend == "webview2_cdp":
            time.sleep(0.5)
        return res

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
        if self._cancelled:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.CANCELLED, started_at=started, finished_at=utc_now_iso())

        if step.action in {"run_command", "write_disposable_file"}:
            return CliInteractionProvider(runtime_provider=self.runtime_provider).execute_action(step, scenario, variables, disposable_dir, evidence_dir, timeout_s)
        if step.action == "sleep":
            time.sleep(min(float(step.params.get("seconds", 0.2)), timeout_s))
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0)
        if not self.capabilities().available:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error="Windows desktop interaction is unavailable in this session")

        if step.action == "launch_application":
            exe = expand_placeholders(str(step.params.get("executable") or scenario.target.executable or ""), variables)
            if not exe:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.ERROR, started_at=started, finished_at=utc_now_iso(), error="launch_application requires target.executable")
            exe_path = Path(exe)
            if not exe_path.is_file():
                resolved = shutil.which(exe)
                if resolved:
                    exe_path = Path(resolved)
                else:
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error=f"Executable not found: {exe}")
            args = [expand_placeholders(str(a), variables) for a in (step.params.get("args") or scenario.target.args)]
            cwd = Path(expand_placeholders(str(step.params.get("cwd") or scenario.target.working_dir or disposable_dir), variables))
            cwd.mkdir(parents=True, exist_ok=True)
            env = dict(os.environ)
            for k, v in scenario.target.env.items():
                env[k] = expand_placeholders(str(v), variables)
            for k, v in (step.params.get("env") or {}).items():
                env[k] = expand_placeholders(str(v), variables)

            backend = scenario.execution.desktop_backend
            if backend == "auto":
                backend = "webview2_cdp" if ("webview2" in str(step.params.get("backend", "")).lower() or exe_path.name.lower() in {"ulvo-desktop.exe", "utavo-desktop.exe"}) else "uia"
            self.active_backend = backend

            if backend == "webview2_cdp":
                port = scenario.execution.cdp_port or find_free_loopback_port()
                self._cdp_port = port
                wv_data = disposable_dir / "webview2_userdata"
                wv_data.mkdir(parents=True, exist_ok=True)
                env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = f"--remote-debugging-port={port}"
                env["WEBVIEW2_USER_DATA_FOLDER"] = str(wv_data)

            handle = ManagedProcessHandle([str(exe_path), *args], cwd=cwd, env=env)
            self._managed_handles.append(handle)
            binding, bind_err = bind_process_identity(handle.pid, expected_executable=str(exe_path), expected_sha256=scenario.target.executable_sha256)
            if bind_err or binding is None:
                self.close()
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), error=bind_err or "Process identity verification failed")
            self._binding = binding

            if backend == "webview2_cdp":
                ws_url, target_meta = wait_for_cdp_page_ws(self._cdp_port or 0, timeout=min(timeout_s, 25.0))
                if not ws_url:
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error="WebView2 CDP endpoint did not become ready")
                self._cdp = LoopbackCdpClient(ws_url, timeout=min(timeout_s, 20.0))
                self._window_title = str((target_meta or {}).get("title", ""))
            else:
                title_hint = step.params.get("window_title_contains") or scenario.target.window_title_contains or ""
                deadline = time.monotonic() + min(timeout_s, 15.0)
                found_win = None
                while time.monotonic() < deadline:
                    wres = _run_uia_ps({"op": "discover_windows", "pid": handle.pid, "window_title_contains": title_hint}, timeout=8.0)
                    wins = wres.get("windows") or []
                    if wins:
                        found_win = wins[0]
                        break
                    time.sleep(0.2)
                if not found_win:
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error=f"No UIA window discovered for pid={handle.pid}")
                self._window_hwnd = int(found_win.get("hwnd", 0))
                self._window_title = str(found_win.get("title", ""))
                self._binding.window_handle = self._window_hwnd
                self._binding.window_title = self._window_title

            obs = {"pid": self._binding.pid, "executable_path": self._binding.executable_path, "executable_sha256": self._binding.executable_sha256, "window_hwnd": self._window_hwnd, "window_title": self._window_title, "backend": self.active_backend}
            self._last_observation.update(obs)
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=obs)

        if step.action == "attach_application":
            pid = int(step.params.get("pid", 0))
            ok, msg = self.attach(pid, expected_exe=scenario.target.executable, expected_sha256=scenario.target.executable_sha256)
            if not ok:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), error=msg)
            self.active_backend = "uia"
            wres = _run_uia_ps({"op": "discover_windows", "pid": pid, "window_title_contains": scenario.target.window_title_contains or ""}, timeout=8.0)
            wins = wres.get("windows") or []
            if not wins:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), error=f"No matching window for attached pid={pid}")
            self._window_hwnd = int(wins[0].get("hwnd", 0))
            self._window_title = str(wins[0].get("title", ""))
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), observation={"pid": pid, "window_hwnd": self._window_hwnd, "window_title": self._window_title})

        drift_err = self._verify_still_bound()
        if drift_err:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), error=drift_err)

        if step.action == "close_application":
            res = self.close()
            v = DogfoodVerdict.PASSED if not res["residual_pids"] else DogfoodVerdict.FAILED
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=v, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=res)

        if step.action == "capture_screenshot":
            shot_path = evidence_dir / "screenshots" / f"{step.id}.png"
            meta = self.capture_evidence(shot_path, step.id, timeout_s=timeout_s)
            if not meta or not meta.get("success", False):
                err_msg = (meta or {}).get("error") or "Screenshot capture failed"
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=meta or {}, error=str(err_msg))
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=meta, screenshot_id=step.id)

        if step.action == "wait_for_state":
            want_text = expand_placeholders(str(step.params.get("visible_text_contains", step.value or "")), variables)
            forbid_text = expand_placeholders(str(step.params.get("visible_text_not_contains", "")), variables)
            deadline = time.monotonic() + timeout_s
            last_text = ""
            while True:
                if self._cancelled:
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.CANCELLED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error="Cancelled during wait_for_state")
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                if self.active_backend == "webview2_cdp" and self._cdp is not None:
                    r = self._cdp_find_and_act("enumerate_controls", None)
                else:
                    r = _run_uia_ps({"op": "enumerate_controls", "pid": self._binding.pid if self._binding else 0, "hwnd": self._window_hwnd or 0, "window_title_contains": self._window_title or ""}, timeout=min(10.0, max(0.2, rem)))
                last_text = str(r.get("visible_text", ""))
                ok_want = (not want_text) or (want_text in last_text)
                ok_forbid = (not forbid_text) or (forbid_text not in last_text)
                if r.get("ok") and ok_want and ok_forbid:
                    self._last_observation["visible_text"] = sanitize_untrusted_observation(last_text)
                    self._last_observation["controls"] = r.get("controls", [])
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation={"matched": True, "visible_text": sanitize_untrusted_observation(last_text)})
                rem_after = deadline - time.monotonic()
                if rem_after <= 0:
                    break
                time.sleep(min(0.25, rem_after))
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.TIMEOUT, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error=f"Timed out waiting for state (want={want_text!r}, forbid={forbid_text!r})", observation={"visible_text": sanitize_untrusted_observation(last_text)})

        eff_op = "activate_control" if step.action == "navigate_view" else step.action
        val = expand_placeholders(str(step.value), variables) if step.value is not None else None
        if self.active_backend == "webview2_cdp" and self._cdp is not None:
            r = self._cdp_find_and_act(eff_op, step.selector, val)
        else:
            r = _run_uia_ps({"op": eff_op, "pid": self._binding.pid if self._binding else 0, "hwnd": self._window_hwnd or 0, "window_title_contains": (step.selector.window_title if step.selector and step.selector.window_title else (self._window_title or "")), "selector": step.selector.model_dump(mode="json") if step.selector else {}, "value": val}, timeout=timeout_s)

        if r.get("visible_text") is not None:
            self._last_observation["visible_text"] = sanitize_untrusted_observation(str(r.get("visible_text", "")))
        if r.get("controls") is not None:
            self._last_observation["controls"] = r.get("controls")
        if r.get("windows") is not None:
            self._last_observation["windows"] = r.get("windows")
        if r.get("control") is not None:
            self._last_observation["last_control"] = r.get("control")

        if r.get("focus_blocked"):
            verdict = DogfoodVerdict.BLOCKED
        elif r.get("timeout"):
            verdict = DogfoodVerdict.TIMEOUT
        elif r.get("ok"):
            verdict = DogfoodVerdict.PASSED
        else:
            verdict = DogfoodVerdict.FAILED
        return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=verdict, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=r, error=None if r.get("ok") else str(r.get("error", "Desktop action failed")))
