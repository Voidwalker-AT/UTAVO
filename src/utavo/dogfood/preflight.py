"""UTAVO v1.5.0 Phase 3 — Execution context preflight across CLI, MCP, Gateway, and Workbench."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence

from pydantic import BaseModel, Field

from .models import DogfoodScenario, validate_scenario_dict
from .provenance import compute_file_sha256


class PreflightCheckResult(BaseModel):
    check_id: str
    status: Literal["PASS", "FAIL", "WARN", "SKIP"]
    blocking: bool = True
    message: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)


class ExecutionPreflightReport(BaseModel):
    surface: str = "cli"
    scenario_id: Optional[str] = None
    status: Literal["READY", "BLOCKED_ENVIRONMENT", "BLOCKED_CONFIGURATION", "DEGRADED_WARNING"] = "READY"
    ready: bool = True
    checks: List[PreflightCheckResult] = Field(default_factory=list)
    blocking_reasons: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _is_path_inside(candidate: Path, protected: Path) -> bool:
    try:
        cand_r = candidate.resolve()
        prot_r = protected.resolve()
        return cand_r == prot_r or prot_r in cand_r.parents
    except Exception:
        return False


def run_execution_preflight(
    scenario_or_raw: Any,
    *,
    surface: str = "cli",
    working_dir: Optional[Path] = None,
    evidence_dir: Optional[Path] = None,
    protected_paths: Sequence[Path] = (),
    min_disk_space_mb: float = 50.0,
    desktop_available_fn: Optional[Callable[[], bool]] = None,
    uia_available_fn: Optional[Callable[[], bool]] = None,
    ulvo_available_fn: Optional[Callable[[], bool]] = None,
    approval_check_fn: Optional[Callable[[DogfoodScenario], bool]] = None,
    disk_free_mb_fn: Optional[Callable[[Path], float]] = None,
) -> ExecutionPreflightReport:
    """Run deterministic pre-execution context checks before launching any scenario."""
    checks: List[PreflightCheckResult] = []
    config_blocked = False
    env_blocked = False

    # 1. Semantic scenario validation
    if isinstance(scenario_or_raw, DogfoodScenario):
        raw = scenario_or_raw.canonical_dict()
        sc, val = validate_scenario_dict(raw)
    elif isinstance(scenario_or_raw, dict):
        sc, val = validate_scenario_dict(scenario_or_raw)
    else:
        sc, val = None, None

    if val is None or not val.valid or sc is None:
        msg = "; ".join(f"{i.code}: {i.message}" for i in (val.issues if val else [])) or "Invalid scenario payload"
        checks.append(PreflightCheckResult(check_id="semantic_validation", status="FAIL", blocking=True, message=msg))
        return ExecutionPreflightReport(
            surface=surface,
            scenario_id=val.scenario_id if val else None,
            status="BLOCKED_CONFIGURATION",
            ready=False,
            checks=checks,
            blocking_reasons=[f"semantic_validation: {msg}"],
        )
    checks.append(PreflightCheckResult(check_id="semantic_validation", status="PASS", blocking=True, message="Scenario semantically valid"))

    # 2. Executable existence & readability
    exe_path: Optional[Path] = None
    if sc.target.executable:
        cand = Path(sc.target.executable)
        if cand.is_file():
            exe_path = cand
            checks.append(PreflightCheckResult(check_id="executable_exists", status="PASS", blocking=True, message=f"Found {cand}"))
        else:
            found_on_path = shutil.which(sc.target.executable)
            if found_on_path and Path(found_on_path).is_file():
                exe_path = Path(found_on_path)
                checks.append(PreflightCheckResult(check_id="executable_exists", status="PASS", blocking=True, message=f"Resolved on PATH: {exe_path}"))
            else:
                env_blocked = True
                checks.append(PreflightCheckResult(check_id="executable_exists", status="FAIL", blocking=True, message=f"Target executable not found: {sc.target.executable}"))
    else:
        checks.append(PreflightCheckResult(check_id="executable_exists", status="SKIP", blocking=False, message="No target.executable specified"))

    # 3. Executable SHA-256 verification
    if sc.target.executable_sha256:
        if exe_path is None:
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="executable_sha256", status="FAIL", blocking=True, message="Cannot verify SHA-256: executable not found"))
        else:
            actual_sha = compute_file_sha256(exe_path)
            expected_sha = sc.target.executable_sha256.strip().lower()
            if actual_sha == expected_sha:
                checks.append(PreflightCheckResult(check_id="executable_sha256", status="PASS", blocking=True, message="Executable SHA-256 verified"))
            else:
                env_blocked = True
                checks.append(PreflightCheckResult(
                    check_id="executable_sha256",
                    status="FAIL",
                    blocking=True,
                    message=f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
                ))
    else:
        checks.append(PreflightCheckResult(check_id="executable_sha256", status="SKIP", blocking=False, message="No pinned executable_sha256"))

    # 4. Working directory writability
    if working_dir is not None:
        wd = Path(working_dir)
        if not wd.exists() or not wd.is_dir():
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="working_dir_writable", status="FAIL", blocking=True, message=f"Working dir missing: {wd}"))
        elif not os.access(str(wd), os.W_OK):
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="working_dir_writable", status="FAIL", blocking=True, message=f"Working dir not writable: {wd}"))
        else:
            checks.append(PreflightCheckResult(check_id="working_dir_writable", status="PASS", blocking=True, message=f"Writable: {wd}"))
    else:
        checks.append(PreflightCheckResult(check_id="working_dir_writable", status="SKIP", blocking=False, message="Default disposable working dir"))

    # 5. Protected path collision check
    collision = None
    for cand_dir in (working_dir, evidence_dir):
        if cand_dir is not None:
            for prot in protected_paths:
                if _is_path_inside(Path(cand_dir), Path(prot)):
                    collision = f"{cand_dir} collides with protected path {prot}"
                    break
    if collision:
        config_blocked = True
        checks.append(PreflightCheckResult(check_id="protected_path_isolation", status="FAIL", blocking=True, message=collision))
    else:
        checks.append(PreflightCheckResult(check_id="protected_path_isolation", status="PASS", blocking=True, message="No protected path collision"))

    # 6. Interactive desktop availability (desktop provider)
    if sc.execution.provider == "desktop":
        if desktop_available_fn is not None:
            desk_ok = bool(desktop_available_fn())
        else:
            desk_ok = (sys.platform == "win32")
        if desk_ok:
            checks.append(PreflightCheckResult(check_id="desktop_session", status="PASS", blocking=True, message="Interactive desktop available"))
        else:
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="desktop_session", status="FAIL", blocking=True, message="Interactive desktop session unavailable"))

        # 7. UIA / desktop backend availability
        if uia_available_fn is not None:
            uia_ok = bool(uia_available_fn())
        else:
            uia_ok = (sys.platform == "win32")
        if uia_ok:
            checks.append(PreflightCheckResult(check_id="desktop_backend", status="PASS", blocking=True, message=f"Desktop backend '{sc.execution.desktop_backend}' available"))
        else:
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="desktop_backend", status="FAIL", blocking=True, message=f"Desktop backend '{sc.execution.desktop_backend}' unavailable"))
    else:
        checks.append(PreflightCheckResult(check_id="desktop_session", status="SKIP", blocking=False, message="Not a desktop scenario"))
        checks.append(PreflightCheckResult(check_id="desktop_backend", status="SKIP", blocking=False, message="Not a desktop scenario"))

    # 8. ULVO runtime availability when runtime_provider == "ulvo"
    if sc.execution.runtime_provider == "ulvo":
        if ulvo_available_fn is not None:
            ulvo_ok = bool(ulvo_available_fn())
        else:
            ulvo_ok = bool(shutil.which("ulvo") or (Path.home() / "scoop" / "shims" / "ulvo.exe").is_file())
        if ulvo_ok:
            checks.append(PreflightCheckResult(check_id="ulvo_runtime", status="PASS", blocking=True, message="ULVO runtime available"))
        else:
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="ulvo_runtime", status="FAIL", blocking=True, message="ULVO runtime binary/daemon unavailable"))
    else:
        checks.append(PreflightCheckResult(check_id="ulvo_runtime", status="SKIP", blocking=False, message=f"runtime_provider={sc.execution.runtime_provider}"))

    # 9. Approval binding check
    if sc.approval_required and approval_check_fn is not None:
        if bool(approval_check_fn(sc)):
            checks.append(PreflightCheckResult(check_id="approval_valid", status="PASS", blocking=True, message="Valid scenario approval present"))
        else:
            config_blocked = True
            checks.append(PreflightCheckResult(check_id="approval_valid", status="FAIL", blocking=True, message="Scenario approval missing or invalidated"))
    else:
        checks.append(PreflightCheckResult(check_id="approval_valid", status="SKIP", blocking=False, message="Approval check deferred or not required"))

    # 10. Network scope policy check
    has_http = any(s.action == "http_request" for s in (list(sc.setup_steps) + list(sc.steps)))
    if has_http and sc.scope.network == "disabled":
        config_blocked = True
        checks.append(PreflightCheckResult(check_id="network_scope", status="FAIL", blocking=True, message="http_request step used while scope.network='disabled'"))
    else:
        checks.append(PreflightCheckResult(check_id="network_scope", status="PASS", blocking=True, message=f"scope.network={sc.scope.network}"))

    # 11. Disk space availability
    probe_dir = Path(evidence_dir or working_dir or Path.cwd())
    try:
        if disk_free_mb_fn is not None:
            free_mb = float(disk_free_mb_fn(probe_dir))
        else:
            usage = shutil.disk_usage(str(probe_dir if probe_dir.exists() else Path.cwd()))
            free_mb = usage.free / (1024 * 1024)
        if free_mb < min_disk_space_mb:
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="disk_space", status="FAIL", blocking=True, message=f"Insufficient disk space: {free_mb:.1f} MiB < {min_disk_space_mb:.1f} MiB"))
        else:
            checks.append(PreflightCheckResult(check_id="disk_space", status="PASS", blocking=True, message=f"{free_mb:.1f} MiB free"))
    except Exception as exc:
        checks.append(PreflightCheckResult(check_id="disk_space", status="WARN", blocking=False, message=f"Disk space probe failed: {exc}"))

    # 12. Evidence directory writability
    if evidence_dir is not None:
        ev = Path(evidence_dir)
        if ev.exists() and (not ev.is_dir() or not os.access(str(ev), os.W_OK)):
            env_blocked = True
            checks.append(PreflightCheckResult(check_id="evidence_dir_writable", status="FAIL", blocking=True, message=f"Evidence dir not writable: {ev}"))
        else:
            checks.append(PreflightCheckResult(check_id="evidence_dir_writable", status="PASS", blocking=True, message=f"Evidence dir ready: {ev}"))
    else:
        checks.append(PreflightCheckResult(check_id="evidence_dir_writable", status="SKIP", blocking=False, message="Default evidence dir"))

    blocking_reasons = [f"{c.check_id}: {c.message}" for c in checks if c.status == "FAIL" and c.blocking]
    warnings = [f"{c.check_id}: {c.message}" for c in checks if c.status == "WARN"]

    if config_blocked:
        status: Literal["READY", "BLOCKED_ENVIRONMENT", "BLOCKED_CONFIGURATION", "DEGRADED_WARNING"] = "BLOCKED_CONFIGURATION"
    elif env_blocked:
        status = "BLOCKED_ENVIRONMENT"
    elif warnings:
        status = "DEGRADED_WARNING"
    else:
        status = "READY"

    return ExecutionPreflightReport(
        surface=surface,
        scenario_id=sc.id,
        status=status,
        ready=(not config_blocked and not env_blocked),
        checks=checks,
        blocking_reasons=blocking_reasons,
        warnings=warnings,
    )
