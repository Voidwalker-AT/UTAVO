"""Base DogfoodInteractionProvider, CliInteractionProvider, and LocalHttpInteractionProvider."""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import threading
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..execution.process_control import ManagedProcessHandle, run_bounded_command
from ..models.policy import ExecutionPolicy
from ..execution.providers import ExecutionMode, select_execution_provider
from .models import (
    DESKTOP_ONLY_ACTIONS,
    DogfoodScenario,
    DogfoodStep,
    DogfoodVerdict,
    HTTP_ONLY_ACTIONS,
    ProviderCapabilityReport,
    ProviderIdentity,
    SUPPORTED_ACTIONS,
    StepResult,
    utc_now_iso,
)
from .process_tree import (
    OwnedProcessIdentity,
    collect_descendant_identities,
    terminate_owned_process_tree,
)
from .process_tree import get_process_executable_path
from .provenance import get_process_creation_time
from .safety import (
    ProcessIdentityBinding,
    bind_process_identity,
    is_safe_subpath,
    redact_sensitive_text,
    sanitize_untrusted_observation,
    sha256_file,
)


def expand_placeholders(value: str, variables: Dict[str, str]) -> str:
    out = value
    for k, v in variables.items():
        out = out.replace("{" + k + "}", v)
    return out


class DogfoodInteractionProvider(ABC):
    name: str = "base"

    def __init__(self, runtime_provider: str = "native") -> None:
        self.runtime_provider = runtime_provider
        self._cancelled = False
        self._cancel_event: Optional[threading.Event] = None
        self._managed_handles: List[ManagedProcessHandle] = []
        self._owned_identities: Dict[int, OwnedProcessIdentity] = {}
        self._attached_identities: Dict[int, OwnedProcessIdentity] = {}
        self._close_owned_application: bool = True
        self._terminate_descendants: bool = True
        self._last_cleanup_result: Optional[Dict[str, Any]] = None
        self._binding: Optional[ProcessIdentityBinding] = None
        self._last_observation: Dict[str, Any] = {}

    def set_cleanup_policy(self, *, close_owned_application: bool = True, terminate_descendants: bool = True) -> None:
        self._close_owned_application = bool(close_owned_application)
        self._terminate_descendants = bool(terminate_descendants)

    def set_cancel_event(self, ev: Optional[threading.Event]) -> None:
        self._cancel_event = ev

    def is_cancelled(self) -> bool:
        return self._cancelled or (self._cancel_event is not None and self._cancel_event.is_set())

    def interruptible_sleep(self, seconds: float) -> bool:
        """Sleep up to `seconds`, returning True if interrupted by cancellation."""
        if seconds <= 0:
            return self.is_cancelled()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.is_cancelled():
                return True
            rem = deadline - time.monotonic()
            if self._cancel_event is not None:
                if self._cancel_event.wait(timeout=min(0.05, max(0.0, rem))):
                    return True
            else:
                time.sleep(min(0.05, max(0.0, rem)))
        return self.is_cancelled()

    def get_ulvo_session_id(self) -> Optional[str]:
        return None

    def preflight_scenario_capabilities(self, scenario: DogfoodScenario) -> Dict[str, Any]:
        cap = self.capabilities()
        supported_set = set(cap.supported_actions)
        items: List[Dict[str, Any]] = []
        blocked_reasons: List[str] = []
        all_steps = list(scenario.setup_steps) + list(scenario.steps)
        for st in all_steps:
            if st.action in supported_set:
                items.append({"kind": "step", "id": st.id, "action": st.action, "status": "VERIFIED_SUPPORTED"})
            else:
                reason = f"Step '{st.id}' action '{st.action}' is unsupported by provider '{self.name}'"
                items.append({"kind": "step", "id": st.id, "action": st.action, "status": "UNSUPPORTED", "reason": reason})
                blocked_reasons.append(reason)
        return {
            "provider": self.name,
            "allowed": len(blocked_reasons) == 0 and cap.available,
            "blocked_reasons": blocked_reasons if cap.available else [f"Provider '{self.name}' is unavailable"] + blocked_reasons,
            "items": items,
        }

    @abstractmethod
    def capabilities(self) -> ProviderCapabilityReport:
        ...

    def identity(self) -> ProviderIdentity:
        cap = self.capabilities()
        return ProviderIdentity(
            interaction_provider=self.name,
            interaction_backend=cap.backends[0] if cap.backends else "default",
            runtime_provider=self.runtime_provider,
            host_platform=platform.platform(),
            interactive_desktop_available=bool(cap.details.get("interactive_desktop", False)),
            uia_available=bool(cap.details.get("uia_available", False)),
            webview2_cdp_supported=bool(cap.details.get("webview2_cdp_supported", False)),
        )

    def preflight(self, scenario: DogfoodScenario) -> Tuple[bool, str]:
        cap = self.capabilities()
        if not cap.available:
            return False, f"Provider '{self.name}' is not available on this host"
        for req in scenario.execution.required_capabilities:
            if req not in cap.supported_actions and req not in cap.backends:
                return False, f"Provider '{self.name}' missing required capability '{req}'"
        return True, "Preflight passed"

    def launch(self, scenario: DogfoodScenario, variables: Dict[str, str], disposable_dir: Path) -> Tuple[bool, str, Dict[str, Any]]:
        return True, "No launch required", {}

    def attach(
        self,
        pid: int,
        expected_exe: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        *,
        ownership: str = "PREEXISTING_ATTACHED",
        role: str = "attached_target",
    ) -> Tuple[bool, str]:
        binding, err = bind_process_identity(pid, expected_executable=expected_exe, expected_sha256=expected_sha256)
        if err or binding is None:
            return False, err or "Failed to bind process identity"
        self._binding = binding
        # Attachment is NEVER ownership and NEVER grants termination authority
        self.register_attached_pid(
            int(binding.pid),
            executable_path=getattr(binding, "executable_path", None),
            creation_time=getattr(binding, "creation_time", None),
            role=role,
            ownership=ownership,
        )
        return True, f"Attached to pid={pid}"

    def observe(self) -> Dict[str, Any]:
        return dict(self._last_observation)

    def register_attached_pid(
        self,
        pid: int,
        *,
        executable_path: Optional[str] = None,
        creation_time: Optional[str] = None,
        parent_pid: Optional[int] = None,
        role: str = "attached_target",
        ownership: str = "PREEXISTING_ATTACHED",
    ) -> None:
        if not pid or int(pid) <= 0:
            return
        p = int(pid)
        ctime = creation_time or get_process_creation_time(p)
        exe = executable_path or get_process_executable_path(p)
        # Never overwrite a genuinely UTAVO-owned process with attached status;
        # otherwise record as non-terminable attached identity.
        if p in self._owned_identities and self._owned_identities[p].is_terminable_owned():
            return
        self._attached_identities[p] = OwnedProcessIdentity(
            pid=p,
            creation_time=ctime,
            executable_path=exe,
            parent_pid=parent_pid,
            depth=0,
            role=role,
            ownership=ownership,
            termination_authorized=False,
        )

    def register_owned_pid(
        self,
        pid: int,
        *,
        executable_path: Optional[str] = None,
        creation_time: Optional[str] = None,
        parent_pid: Optional[int] = None,
        role: str = "owned",
        ownership: str = "UTAVO_CREATED",
        termination_authorized: bool = True,
    ) -> None:
        if not pid or int(pid) <= 0:
            return
        p = int(pid)
        if p in self._attached_identities:
            return
        ctime = creation_time or get_process_creation_time(p)
        exe = executable_path or get_process_executable_path(p)
        existing = self._owned_identities.get(p)
        if existing is None:
            self._owned_identities[p] = OwnedProcessIdentity(
                pid=p,
                creation_time=ctime,
                executable_path=exe,
                parent_pid=parent_pid,
                depth=0 if role == "root" else 1,
                role=role,
                ownership=ownership,
                termination_authorized=termination_authorized,
            )
        else:
            if existing.creation_time is None and ctime is not None:
                existing.creation_time = ctime
            if existing.executable_path is None and exe is not None:
                existing.executable_path = exe

    def is_pid_owned(self, pid: int) -> bool:
        p = int(pid or 0)
        if p <= 0 or p in self._attached_identities:
            return False
        ident = self._owned_identities.get(p)
        if ident is not None:
            return ident.is_terminable_owned()
        for h in list(self._managed_handles):
            if getattr(h, "pid", None) and int(h.pid) == p:
                return True
        return False

    def get_attached_pids(self) -> List[int]:
        return sorted(self._attached_identities.keys())

    def get_owned_identities_snapshot(self) -> List[Dict[str, Any]]:
        return [ident.to_dict() for ident in self._owned_identities.values()]

    def get_attached_identities_snapshot(self) -> List[Dict[str, Any]]:
        return [ident.to_dict() for ident in self._attached_identities.values()]

    def get_owned_pids(self) -> List[int]:
        pids: List[int] = []
        for h in list(self._managed_handles):
            pid = getattr(h, "pid", None)
            if pid and int(pid) not in self._attached_identities:
                pids.append(int(pid))
        for p, ident in self._owned_identities.items():
            if p not in pids and p not in self._attached_identities and ident.is_terminable_owned():
                pids.append(p)
        return pids

    def capture_state_snapshot(self, *, recording_level: str = "standard") -> Dict[str, Any]:
        obs = self.observe()
        return {
            "owned_pids": self.get_owned_pids(),
            "last_exit_code": obs.get("exit_code"),
            "observation_boundary": "provider_base_observe",
        }

    @abstractmethod
    def execute_action(
        self,
        step: DogfoodStep,
        scenario: DogfoodScenario,
        variables: Dict[str, str],
        disposable_dir: Path,
        evidence_dir: Path,
        timeout_s: float,
    ) -> StepResult:
        ...

    def capture_evidence(self, output_path: Path, step_id: str) -> Optional[Dict[str, Any]]:
        return None

    def cancel(self) -> None:
        self._cancelled = True
        self.close(
            close_owned_application=self._close_owned_application,
            terminate_descendants=self._terminate_descendants,
        )

    def close(
        self,
        *,
        close_owned_application: Optional[bool] = None,
        terminate_descendants: Optional[bool] = None,
    ) -> Dict[str, Any]:
        eff_close = self._close_owned_application if close_owned_application is None else bool(close_owned_application)
        eff_desc = self._terminate_descendants if terminate_descendants is None else bool(terminate_descendants)
        for h in list(self._managed_handles):
            if getattr(h, "pid", None):
                self.register_owned_pid(int(h.pid), role="root", ownership="UTAVO_CREATED", termination_authorized=True)
        # Never promote an attached/preexisting binding into _owned_identities.
        # If _binding is not in _owned_identities and not in _attached_identities,
        # treat it as UNKNOWN / non-terminable (fail-closed against accidental termination).
        _raw_b_pid = getattr(self._binding, "pid", None) if self._binding is not None else None
        _b_pid: Optional[int] = None
        if _raw_b_pid is not None and not isinstance(_raw_b_pid, (bool, float)):
            try:
                _cand_b_pid = int(_raw_b_pid)
                if _cand_b_pid > 0:
                    _b_pid = _cand_b_pid
            except (TypeError, ValueError):
                _b_pid = None
        if _b_pid is not None:
            if _b_pid not in self._owned_identities and _b_pid not in self._attached_identities:
                self.register_attached_pid(
                    _b_pid,
                    executable_path=getattr(self._binding, "executable_path", None),
                    creation_time=getattr(self._binding, "creation_time", None),
                    role="bound_target_unknown_ownership",
                    ownership="UNKNOWN",
                )
        _was_bound_owned = (_b_pid is not None and _b_pid in self._owned_identities)
        res = terminate_owned_process_tree(
            dict(self._owned_identities),
            managed_handles=list(self._managed_handles) if eff_close else [],
            graceful_close_fn=None,
            terminate_timeout_s=5.0,
            close_owned_application=eff_close,
            terminate_descendants=eff_desc,
            attached_identities=dict(self._attached_identities),
        )
        unresolved = {int(p) for p in (res.get("residual_pids") or [])} | {int(p) for p in (res.get("unverified_pids") or [])}
        kept = {int(p) for p in (res.get("kept_alive_pids") or [])}
        retain = unresolved | kept
        # Preserve unresolved or intentionally kept-alive handles/identities so ownership truth is never lost.
        self._managed_handles = [
            h for h in self._managed_handles
            if getattr(h, "pid", None) and int(h.pid) in retain
        ]
        self._owned_identities = {
            pid: ident for pid, ident in self._owned_identities.items()
            if int(pid) in retain
        }
        res["retained_unresolved_pids"] = sorted(unresolved)
        res["close_owned_application_policy"] = eff_close
        res["terminate_descendants_policy"] = eff_desc
        if self._binding is None:
            res["binding_status"] = "missing"
        elif _b_pid is None:
            res["binding_status"] = "invalid_pid"
        else:
            res["binding_status"] = "bound_owned" if _was_bound_owned else "bound_unowned"
        self._last_cleanup_result = res
        return res

    def cleanup(
        self,
        disposable_dir: Path,
        remove_disposable: bool = True,
        *,
        close_owned_application: Optional[bool] = None,
        terminate_descendants: Optional[bool] = None,
    ) -> Dict[str, Any]:
        eff_close = self._close_owned_application if close_owned_application is None else bool(close_owned_application)
        eff_desc = self._terminate_descendants if terminate_descendants is None else bool(terminate_descendants)
        res = self.close(
            close_owned_application=eff_close,
            terminate_descendants=eff_desc,
        )
        removed: List[str] = []
        residual_paths: List[str] = []
        retained_paths: List[Dict[str, Any]] = []
        kept_pids = sorted({int(p) for p in (res.get("kept_alive_pids") or [])})
        detached_pids = sorted({int(p) for p in (res.get("detached_pids") or [])})
        skip_for_live_owned = (not eff_close) and bool(kept_pids)
        skip_for_detached = res.get("cleanup_state") == "DETACHED" or bool(detached_pids)
        if disposable_dir.exists():
            if not remove_disposable:
                retained_paths.append({
                    "path": str(disposable_dir),
                    "reason": "remove_disposable_false",
                    "associated_pids": sorted(set(kept_pids) | set(detached_pids)),
                    "ownership": "OWNED" if kept_pids else ("NON_OWNED_DETACHED" if detached_pids else "UNKNOWN"),
                    "safe_release_hint": "Retained by caller policy (remove_disposable=False).",
                })
            elif skip_for_live_owned:
                retained_paths.append({
                    "path": str(disposable_dir),
                    "reason": "kept_alive_owned_process",
                    "associated_pids": kept_pids,
                    "ownership": "OWNED",
                    "safe_release_hint": "Safe to remove only after kept-alive owned PIDs exit.",
                })
            elif skip_for_detached:
                retained_paths.append({
                    "path": str(disposable_dir),
                    "reason": "detached_process_may_hold_handles",
                    "associated_pids": detached_pids,
                    "ownership": "NON_OWNED_DETACHED",
                    "safe_release_hint": "Safe to remove only after detached/attached PIDs release handles or exit.",
                })
            elif _contains_reparse_point(disposable_dir):
                res["errors"].append(f"Refusing to remove disposable dir containing symlink/junction/reparse point: {disposable_dir}")
                res["cleanup_reason_code"] = "REPARSE_POINT_REFUSED"
                residual_paths.append(str(disposable_dir))
            else:
                try:
                    shutil.rmtree(disposable_dir)
                    removed.append(str(disposable_dir))
                except Exception as exc:
                    res["errors"].append(f"Failed removing disposable dir: {exc}")
                    residual_paths.append(str(disposable_dir))
        res["disposable_paths_removed"] = removed
        res["residual_paths"] = residual_paths
        res["retained_paths"] = retained_paths
        res["close_owned_application_policy"] = eff_close
        res["terminate_descendants_policy"] = eff_desc
        unverified = res.get("unverified_pids") or []
        cstate = res.get("cleanup_state")
        res["succeeded"] = (
            len(res["residual_pids"]) == 0
            and len(unverified) == 0
            and len(residual_paths) == 0
            and len(res["errors"]) == 0
            and (cstate is None or cstate in {"CLEANUP_CONFIRMED", "KEPT_ALIVE", "DETACHED"})
        )
        self._last_cleanup_result = res
        return res


class CliInteractionProvider(DogfoodInteractionProvider):
    name = "cli"

    def capabilities(self) -> ProviderCapabilityReport:
        supported = ["run_command", "launch_process", "wait_for_exit", "terminate_process", "write_disposable_file", "sleep", "observe_state"]
        return ProviderCapabilityReport(
            provider="cli",
            available=True,
            backends=["native_subprocess", "ulvo_provider_optional"],
            supported_actions=supported,
            unsupported_actions=sorted(SUPPORTED_ACTIONS - set(supported)),
            limitations=["CLI provider does not support desktop GUI controls or screenshots."],
            details={"interactive_desktop": False, "uia_available": False, "webview2_cdp_supported": False},
        )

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
        if step.action in DESKTOP_ONLY_ACTIONS or step.action in HTTP_ONLY_ACTIONS:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error=f"Action '{step.action}' is unsupported by CLI provider")
        if self._cancelled:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.CANCELLED, started_at=started, finished_at=utc_now_iso())

        cwd = Path(expand_placeholders(str(step.params.get("cwd") or scenario.target.working_dir or disposable_dir), variables))
        cwd.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        for k, v in scenario.target.env.items():
            env[k] = expand_placeholders(str(v), variables)
        for k, v in (step.params.get("env") or {}).items():
            env[k] = expand_placeholders(str(v), variables)

        if step.action == "sleep":
            interrupted = self.interruptible_sleep(min(float(step.params.get("seconds", 0.2)), timeout_s))
            verdict = DogfoodVerdict.CANCELLED if interrupted else DogfoodVerdict.PASSED
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=verdict, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0)

        if step.action == "write_disposable_file":
            rel = str(step.params.get("relative_path", ""))
            dest = disposable_dir / rel
            if not is_safe_subpath(dest, disposable_dir):
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error="Path traversal blocked")
            dest.parent.mkdir(parents=True, exist_ok=True)
            content = expand_placeholders(str(step.params.get("content", step.value or "")), variables)
            dest.write_text(content, encoding="utf-8")
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation={"written_path": str(dest), "sha256": sha256_file(dest)})

        if step.action == "observe_state":
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=self.observe())

        if step.action == "launch_process":
            cmd = [expand_placeholders(str(x), variables) for x in (step.command or [])]
            if not cmd:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.ERROR, started_at=started, finished_at=utc_now_iso(), error="launch_process requires command")
            handle = ManagedProcessHandle(cmd, cwd=cwd, env=env)
            self._managed_handles.append(handle)
            self.register_owned_pid(handle.pid, role="root")
            binding, _err = bind_process_identity(handle.pid)
            self._binding = binding
            obs = {"pid": handle.pid, "cleanup_mechanism": handle.cleanup_mechanism}
            self._last_observation.update(obs)
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=obs)

        if step.action == "wait_for_exit":
            if not self._managed_handles:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.ERROR, started_at=started, finished_at=utc_now_iso(), error="No owned process to wait for")
            h = self._managed_handles[-1]
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if self.is_cancelled():
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.CANCELLED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0)
                rc = h.poll()
                if rc is not None:
                    expected = step.expected_exit_code
                    v = DogfoodVerdict.PASSED if (expected is None or rc == expected) else DogfoodVerdict.FAILED
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=v, exit_code=rc, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0)
                self.interruptible_sleep(0.05)
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.TIMEOUT, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error=f"Process did not exit within {timeout_s}s")

        if step.action == "terminate_process":
            res = self.close()
            v = DogfoodVerdict.PASSED if not res["residual_pids"] else DogfoodVerdict.FAILED
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=v, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, observation=res)

        if step.action == "run_command":
            cmd = [expand_placeholders(str(x), variables) for x in (step.command or [])]
            if not cmd:
                return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.ERROR, started_at=started, finished_at=utc_now_iso(), error="run_command requires command")
            if self.runtime_provider == "ulvo":
                try:
                    provider_obj, _sel = select_execution_provider(cwd, requested_mode=ExecutionMode.ULVO)
                    exec_res = provider_obj.execute(cmd, cwd=cwd, env=env, timeout_s=timeout_s)
                    rc, stdout, stderr, timed_out = exec_res.exit_code, exec_res.stdout or "", exec_res.stderr or "", exec_res.timed_out
                except Exception as exc:
                    return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error=f"ULVO runtime provider unavailable: {exc}")
            else:
                pol = ExecutionPolicy(timeout_seconds=timeout_s, max_output_bytes=scenario.evidence.max_log_bytes)
                res = run_bounded_command(cmd, cwd=cwd, policy=pol, env=env)
                rc = res.exit_code if hasattr(res, "exit_code") else res["exit_code"]
                stdout = str((res.stdout if hasattr(res, "stdout") else res["stdout"]) or "")
                stderr = str((res.stderr if hasattr(res, "stderr") else res["stderr"]) or "")
                timed_out = bool(res.timed_out if hasattr(res, "timed_out") else res["timed_out"])

            if scenario.evidence.redact_secrets:
                stdout = redact_sensitive_text(stdout)
                stderr = redact_sensitive_text(stderr)
            parsed_json = None
            if stdout.strip().startswith("{") or stdout.strip().startswith("["):
                try:
                    parsed_json = json.loads(stdout.strip())
                except Exception:
                    parsed_json = None
            obs = {"command": cmd, "exit_code": rc, "timed_out": timed_out, "parsed_json": parsed_json, "stdout_observation": sanitize_untrusted_observation(stdout)}
            self._last_observation = obs
            if timed_out:
                verdict, err_msg = DogfoodVerdict.TIMEOUT, f"Command timed out after {timeout_s}s"
            else:
                expected = step.expected_exit_code
                ok = (rc == expected) if expected is not None else (rc == 0)
                verdict = DogfoodVerdict.PASSED if ok else DogfoodVerdict.FAILED
                err_msg = None if ok else f"Command exited with code {rc}"
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=verdict, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, exit_code=rc, stdout=stdout, stderr=stderr, observation=obs, error=err_msg)

        return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error=f"Unhandled action '{step.action}'")


class LocalHttpInteractionProvider(DogfoodInteractionProvider):
    name = "http"

    def capabilities(self) -> ProviderCapabilityReport:
        supported = ["http_request", "sleep", "observe_state", "write_disposable_file"]
        return ProviderCapabilityReport(
            provider="http",
            available=True,
            backends=["urllib_loopback"],
            supported_actions=supported,
            unsupported_actions=sorted(SUPPORTED_ACTIONS - set(supported)),
            limitations=["Restricted to loopback URLs unless scope.network=explicitly_approved."],
            details={"interactive_desktop": False, "uia_available": False, "webview2_cdp_supported": False},
        )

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
        if step.action != "http_request":
            if step.action in {"sleep", "observe_state", "write_disposable_file"}:
                return CliInteractionProvider(runtime_provider=self.runtime_provider).execute_action(step, scenario, variables, disposable_dir, evidence_dir, timeout_s)
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.BLOCKED, started_at=started, finished_at=utc_now_iso(), error=f"Action '{step.action}' unsupported by HTTP provider")

        url = expand_placeholders(str(step.params.get("url") or scenario.target.base_url or ""), variables)
        method = str(step.params.get("method", "GET")).upper()
        body_raw = step.params.get("body")
        data = json.dumps(body_raw).encode("utf-8") if isinstance(body_raw, (dict, list)) else (str(body_raw).encode("utf-8") if body_raw is not None else None)
        headers = {"Content-Type": "application/json"} if isinstance(body_raw, (dict, list)) else {}
        headers.update({str(k): str(v) for k, v in (step.params.get("headers") or {}).items()})
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                status = resp.status
                text = resp.read(scenario.evidence.max_log_bytes).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status = exc.code
            text = exc.read(scenario.evidence.max_log_bytes).decode("utf-8", errors="replace")
        except Exception as exc:
            return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.ERROR, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, error=str(exc))

        parsed = None
        try:
            parsed = json.loads(text)
        except Exception:
            pass
        obs = {"url": url, "method": method, "status_code": status, "parsed_json": parsed, "body_observation": sanitize_untrusted_observation(text)}
        self._last_observation = obs
        expected_status = step.params.get("expected_status")
        ok = (status == int(expected_status)) if expected_status is not None else (200 <= status < 400)
        return StepResult(step_id=step.id, action=step.action, phase=step.phase, verdict=DogfoodVerdict.PASSED if ok else DogfoodVerdict.FAILED, started_at=started, finished_at=utc_now_iso(), duration_ms=(time.monotonic()-t0)*1000.0, stdout=text, observation=obs)


def _is_reparse_point(path: Path) -> bool:
    try:
        if os.path.islink(path):
            return True
        if hasattr(os.path, "isjunction") and os.path.isjunction(path):
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if attrs & reparse_flag:
            return True
    except OSError:
        return True
    return False


def _contains_reparse_point(root: Path) -> bool:
    if _is_reparse_point(root):
        return True
    walk_errors: list[OSError] = []

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(exc)

    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_walk_error):
            if walk_errors:
                return True
            dp = Path(dirpath)
            for name in list(dirnames) + list(filenames):
                if _is_reparse_point(dp / name):
                    return True
    except OSError:
        return True
    return bool(walk_errors)
