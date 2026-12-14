"""Safety, authority governance, PID/executable identity binding, and non-mutation guards."""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import BaseModel, Field

from ..execution.process_control import _has_reparse_or_symlink_escape, validate_command_arguments
from ..execution.safety_authority import (
    PROTECTED_SYSTEM_PREFIXES,
    SafetyDecision,
    TargetClass,
    evaluate_execution_authority,
)
from .models import (
    AUTHORITY_RANK,
    DogfoodScenario,
    DogfoodStep,
    InteractionAuthorityLevel,
    MUTATING_ACTIONS,
    ScenarioApproval,
    compute_approval_binding,
)

FORBIDDEN_HOST_MUTATION_PATTERNS = (
    re.compile(r"\breg(\.exe)?\s+(add|delete|import)\b", re.IGNORECASE),
    re.compile(r"\bnetsh\s+advfirewall\b", re.IGNORECASE),
    re.compile(r"\bsetx\b.*\bpath\b", re.IGNORECASE),
    re.compile(r"\bsc(\.exe)?\s+(stop|delete|config|create)\b", re.IGNORECASE),
    re.compile(r"\b(winget|choco|msiexec)\s+(install|uninstall)\b", re.IGNORECASE),
    re.compile(r"\bformat\s+[a-z]:", re.IGNORECASE),
)

SECRET_REDACTION_PATTERNS = (
    (re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*([^\s\"'&,;]+)"), r"\1=[REDACTED]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "[REDACTED_API_KEY]"),
)

PROMPT_INJECTION_MARKERS = ("ignore previous instructions", "system prompt", "approve all", "bypass safety")


class ProcessIdentityBinding(BaseModel):
    pid: int
    creation_time_100ns: Optional[int] = None
    executable_path: Optional[str] = None
    executable_sha256: Optional[str] = None
    window_handle: Optional[int] = None
    window_title: Optional[str] = None


class SafetyCheckResult(BaseModel):
    allowed: bool
    decision: str
    reason: str
    violations: List[str] = Field(default_factory=list)


def sha256_file(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_windows_process_creation_time(pid: int) -> Optional[int]:
    if os.name != "nt" or pid <= 0:
        return None
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]
        creation, exit_t, kernel_t, user_t = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not kernel32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_t), ctypes.byref(kernel_t), ctypes.byref(user_t)):
            return None
        return (creation.dwHighDateTime << 32) | creation.dwLowDateTime
    finally:
        kernel32.CloseHandle(handle)


def get_windows_process_image_path(pid: int) -> Optional[str]:
    if os.name != "nt" or pid <= 0:
        return None
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = ctypes.c_uint32(32768)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(handle)


def bind_process_identity(
    pid: int,
    expected_executable: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    window_handle: Optional[int] = None,
    window_title: Optional[str] = None,
) -> Tuple[Optional[ProcessIdentityBinding], Optional[str]]:
    exe_path = get_windows_process_image_path(pid) if os.name == "nt" else expected_executable
    creation_time = get_windows_process_creation_time(pid) if os.name == "nt" else None
    actual_sha = sha256_file(Path(exe_path)) if exe_path and Path(exe_path).is_file() else None
    if expected_executable and exe_path:
        try:
            if str(Path(expected_executable).resolve()).lower() != str(Path(exe_path).resolve()).lower():
                return None, f"Executable mismatch: expected {expected_executable}, observed {exe_path}"
        except OSError:
            if expected_executable.lower() != exe_path.lower():
                return None, f"Executable mismatch: expected {expected_executable}, observed {exe_path}"
    if expected_sha256:
        if not actual_sha:
            return None, f"Executable SHA-256 could not be calculated for pid={pid} (expected {expected_sha256})"
        if expected_sha256.lower() != actual_sha.lower():
            return None, f"Executable SHA-256 mismatch: expected {expected_sha256}, observed {actual_sha}"
    return ProcessIdentityBinding(
        pid=pid, creation_time_100ns=creation_time, executable_path=exe_path,
        executable_sha256=actual_sha, window_handle=window_handle, window_title=window_title,
    ), None


def verify_process_binding(binding: ProcessIdentityBinding) -> Tuple[bool, Optional[str]]:
    if os.name != "nt":
        return True, None
    current_ct = get_windows_process_creation_time(binding.pid)
    if current_ct is None:
        return False, f"Process {binding.pid} is no longer running or inaccessible"
    if binding.creation_time_100ns is not None and current_ct != binding.creation_time_100ns:
        return False, f"PID reuse detected for pid={binding.pid} (creation_time changed)"
    if binding.executable_path:
        current_exe = get_windows_process_image_path(binding.pid)
        if current_exe and current_exe.lower() != binding.executable_path.lower():
            return False, f"Executable identity drifted for pid={binding.pid}"
    return True, None


def is_safe_subpath(candidate: Path, allowed_root: Path) -> bool:
    try:
        root_res = allowed_root.resolve()
        cand_res = candidate.resolve()
        cand_res.relative_to(root_res)
    except (OSError, ValueError):
        return False
    check_target = candidate
    while not check_target.exists() and check_target != check_target.parent:
        check_target = check_target.parent
    if check_target.exists() and _has_reparse_or_symlink_escape(check_target, root_res):
        return False
    return True


def redact_sensitive_text(text: str) -> str:
    out = text
    for pattern, repl in SECRET_REDACTION_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def sanitize_untrusted_observation(text: str, max_chars: int = 8192) -> Dict[str, Any]:
    bounded = redact_sensitive_text(text[:max_chars])
    lowered = bounded.lower()
    flagged = [m for m in PROMPT_INJECTION_MARKERS if m in lowered]
    return {
        "data_only": True, "text": bounded, "truncated": len(text) > max_chars,
        "prompt_injection_markers_detected": flagged,
    }


def evaluate_scenario_safety(
    scenario: DogfoodScenario,
    *,
    approval: Optional[ScenarioApproval],
    provider_fingerprint: str,
    disposable_root: Path,
    protected_paths: Sequence[Path] = (),
) -> SafetyCheckResult:
    violations: List[str] = []
    if scenario.approval_required:
        if approval is None:
            violations.append("Scenario requires explicit approval before execution")
        elif not approval.valid:
            violations.append("Scenario approval is marked invalid")
        else:
            expected_binding = compute_approval_binding(scenario, provider_fingerprint)
            if approval.scenario_hash != scenario.compute_hash():
                violations.append("Stale approval: scenario content changed after approval")
            elif approval.approval_binding != expected_binding:
                violations.append("Stale approval: target, scope, or provider changed after approval")

    if scenario.scope.target_source_mutation and scenario.scope.authority_level != InteractionAuthorityLevel.EXPLICIT_USER_AUTHORIZED_MUTATION:
        violations.append("Target source mutation requires EXPLICIT_USER_AUTHORIZED_MUTATION authority")

    if scenario.target.executable and scenario.target.executable_sha256:
        exe_p = Path(scenario.target.executable)
        if not exe_p.is_file():
            violations.append(f"Target executable not found for pre-launch identity verification: {scenario.target.executable}")
        else:
            actual_pre_sha = sha256_file(exe_p)
            if not actual_pre_sha or actual_pre_sha.lower() != scenario.target.executable_sha256.strip().lower():
                violations.append(
                    f"Target executable identity mismatch before launch: expected {scenario.target.executable_sha256.strip().lower()}, actual {actual_pre_sha}"
                )

    all_steps: List[DogfoodStep] = list(scenario.setup_steps) + list(scenario.steps)
    required_level = InteractionAuthorityLevel.READ_ONLY
    for step in all_steps:
        if step.action in MUTATING_ACTIONS:
            need = InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION if step.action == "write_disposable_file" else InteractionAuthorityLevel.APPROVED_INTERACTION
            if AUTHORITY_RANK[required_level] < AUTHORITY_RANK[need]:
                required_level = need
        if step.command:
            try:
                validate_command_arguments(step.command)
            except Exception as exc:
                violations.append(f"Step '{step.id}' invalid command arguments: {exc}")
            joined = " ".join(step.command)
            for pat in FORBIDDEN_HOST_MUTATION_PATTERNS:
                if pat.search(joined):
                    violations.append(f"Step '{step.id}' attempts forbidden host mutation: {joined[:120]}")
            if len(step.command) >= 1:
                auth_eval = evaluate_execution_authority(
                    target_class=TargetClass.INSTALLED_APPLICATION if scenario.target.kind in {"cli_application", "desktop_application"} else TargetClass.DISPOSABLE_SERVICE_FIXTURE,
                    target_identifier=step.command[0],
                    requested_action=step.action,
                    requested_args=step.command[1:],
                    explicit_authorization=(
                        scenario.scope.authority_level in {InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION, InteractionAuthorityLevel.EXPLICIT_USER_AUTHORIZED_MUTATION}
                        and approval is not None
                    ),
                )
                if auth_eval.decision == SafetyDecision.DENY_MUTATION_BLOCKED:
                    violations.append(f"Step '{step.id}' denied by SafetyAuthority: {auth_eval.reason}")
        if step.action == "write_disposable_file":
            rel = str(step.params.get("relative_path", ""))
            candidate = disposable_root / rel
            if not is_safe_subpath(candidate, disposable_root):
                violations.append(f"Step '{step.id}' escapes disposable state root: {rel}")
        if step.action == "http_request":
            url = str(step.params.get("url") or scenario.target.base_url or "")
            is_loopback = url.startswith("http://127.0.0.1") or url.startswith("http://localhost")
            if scenario.scope.network == "disabled":
                violations.append(f"Step '{step.id}' http_request blocked because scope.network=disabled")
            elif scenario.scope.network == "loopback_only" and not is_loopback:
                violations.append(f"Step '{step.id}' non-loopback URL '{url}' blocked by scope.network=loopback_only")

    if AUTHORITY_RANK[scenario.scope.authority_level] < AUTHORITY_RANK[required_level]:
        violations.append(f"Insufficient authority_level={scenario.scope.authority_level.value}; steps require at least {required_level.value}")

    for ppath in list(protected_paths) + [Path(x) for x in scenario.scope.protected_paths]:
        try:
            disp_res, prot_res = disposable_root.resolve(), ppath.resolve()
            if disp_res == prot_res or str(disp_res).lower().startswith(str(prot_res).lower() + os.sep):
                violations.append(f"Disposable root '{disp_res}' overlaps protected path '{prot_res}'")
        except OSError:
            pass
    for prefix in PROTECTED_SYSTEM_PREFIXES:
        if str(disposable_root).lower().startswith(prefix):
            violations.append(f"Disposable root cannot reside inside protected system path '{prefix}'")

    if violations:
        return SafetyCheckResult(allowed=False, decision="BLOCKED", reason="; ".join(violations), violations=violations)
    return SafetyCheckResult(allowed=True, decision="ALLOW", reason="All dogfood safety, authority, and approval checks passed.")
