"""UTAVO v1.5.0 Phase 4 — Actual application identity and provenance verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pydantic import BaseModel, Field

from .models import LaunchLane, is_valid_sha256


def compute_file_sha256(path: Path) -> Optional[str]:
    try:
        p = Path(path)
        if not p.is_file():
            return None
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception:
        return None


class ProcessIdentityRecord(BaseModel):
    pid: int
    creation_time: Optional[str] = None
    executable_path: Optional[str] = None
    executable_sha256: Optional[str] = None
    parent_pid: Optional[int] = None
    command_line_redacted: Optional[str] = None


class ApplicationProvenance(BaseModel):
    expected_executable: Optional[str] = None
    expected_sha256: Optional[str] = None
    expected_lane: Optional[LaunchLane] = None
    actual_lane: Optional[LaunchLane] = None
    launcher: Optional[ProcessIdentityRecord] = None
    window_owner: Optional[ProcessIdentityRecord] = None
    hwnd: Optional[int] = None
    window_title: Optional[str] = None
    parent_child_chain: List[int] = Field(default_factory=list)
    launcher_matches_window_owner: bool = False
    sha256_verified: bool = False
    provenance_valid: bool = False
    mismatch_reasons: List[str] = Field(default_factory=list)


def verify_application_provenance(
    *,
    expected_executable: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    expected_lane: Optional[LaunchLane] = None,
    actual_lane: Optional[LaunchLane] = None,
    launcher: Optional[ProcessIdentityRecord] = None,
    window_owner: Optional[ProcessIdentityRecord] = None,
    hwnd: Optional[int] = None,
    window_title: Optional[str] = None,
    parent_child_chain: Sequence[int] = (),
    session_mode: str = "qualification",
    authorized_pids: Optional[Sequence[int]] = None,
    expected_window_title_contains: Optional[str] = None,
) -> ApplicationProvenance:
    """Verify actual launched & window-owning application identity against expected provenance."""
    reasons: List[str] = []
    chain = list(parent_child_chain)
    exp_sha = expected_sha256.strip().lower() if isinstance(expected_sha256, str) and expected_sha256.strip() else None

    if launcher is None or launcher.pid <= 0:
        reasons.append("missing_or_invalid_launcher_pid")

    # Determine effective target identity (window owner takes precedence when present)
    effective = window_owner if window_owner is not None else launcher
    if effective is None or effective.pid <= 0:
        reasons.append("missing_or_invalid_effective_pid")

    # Lane separation check
    if expected_lane is not None and actual_lane is not None and expected_lane != actual_lane:
        reasons.append(f"launch_lane_mismatch: expected={expected_lane.value}, actual={actual_lane.value}")

    # Launcher vs window owner relationship
    launcher_matches = False
    if launcher is not None and window_owner is not None:
        launcher_matches = (
            launcher.pid == window_owner.pid
            and (
                not launcher.creation_time
                or not window_owner.creation_time
                or launcher.creation_time == window_owner.creation_time
            )
        )
        if not launcher_matches:
            # Verify parent-child lineage
            in_chain = (
                (window_owner.parent_pid == launcher.pid)
                or (launcher.pid in chain and window_owner.pid in chain)
            )
            if not in_chain:
                reasons.append(
                    f"unrelated_window_owner_process: launcher_pid={launcher.pid}, window_owner_pid={window_owner.pid}"
                )
            # If launcher spawned a different binary, window owner's SHA-256 MUST still match expected_sha256
            if (
                launcher.executable_sha256
                and window_owner.executable_sha256
                and launcher.executable_sha256.lower() != window_owner.executable_sha256.lower()
                and exp_sha
                and window_owner.executable_sha256.lower() != exp_sha
            ):
                reasons.append("launcher_handoff_binary_unverified")

    # Foreign HWND ownership check against authorized PIDs
    if authorized_pids is not None and window_owner is not None:
        auth_set = set(authorized_pids)
        if window_owner.pid not in auth_set:
            reasons.append(f"foreign_window_owner_pid: pid={window_owner.pid} not in authorized_pids")

    # Executable SHA-256 verification
    actual_sha = None
    if effective is not None:
        if effective.executable_sha256:
            actual_sha = effective.executable_sha256.strip().lower()
        elif effective.executable_path:
            actual_sha = compute_file_sha256(Path(effective.executable_path))

    sha_verified = False
    if session_mode == "qualification" and expected_executable:
        if not exp_sha or not is_valid_sha256(exp_sha):
            reasons.append("missing_or_invalid_expected_sha256_in_qualification")
        elif not actual_sha:
            reasons.append("actual_executable_sha256_unavailable")
        elif actual_sha != exp_sha:
            reasons.append(f"executable_sha256_mismatch: expected={exp_sha}, actual={actual_sha}")
        else:
            sha_verified = True
    elif exp_sha and actual_sha:
        if actual_sha == exp_sha:
            sha_verified = True
        else:
            reasons.append(f"executable_sha256_mismatch: expected={exp_sha}, actual={actual_sha}")

    # Expected executable basename sanity check (guards against spoofed window titles on wrong binary)
    if expected_executable and effective is not None and effective.executable_path:
        exp_name = Path(expected_executable).name.lower()
        act_name = Path(effective.executable_path).name.lower()
        if exp_name and act_name and exp_name != act_name and not sha_verified:
            reasons.append(f"executable_name_mismatch: expected={exp_name}, actual={act_name}")

    # Optional expected window title check
    if expected_window_title_contains and window_title is not None:
        if expected_window_title_contains.lower() not in window_title.lower():
            reasons.append(
                f"window_title_mismatch: expected_substring={expected_window_title_contains!r}, actual={window_title!r}"
            )

    return ApplicationProvenance(
        expected_executable=expected_executable,
        expected_sha256=exp_sha,
        expected_lane=expected_lane,
        actual_lane=actual_lane,
        launcher=launcher,
        window_owner=window_owner,
        hwnd=hwnd,
        window_title=window_title,
        parent_child_chain=chain,
        launcher_matches_window_owner=launcher_matches,
        sha256_verified=sha_verified,
        provenance_valid=(len(reasons) == 0),
        mismatch_reasons=reasons,
    )


def get_process_creation_time(pid: int) -> Optional[float]:
    """Return Unix epoch creation time for a live PID using Win32 GetProcessTimes (no psutil required)."""
    if not pid or pid <= 0:
        return None
    import sys
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if h:
                try:
                    c_time = wintypes.FILETIME()
                    e_time = wintypes.FILETIME()
                    k_time = wintypes.FILETIME()
                    u_time = wintypes.FILETIME()
                    if k32.GetProcessTimes(h, ctypes.byref(c_time), ctypes.byref(e_time), ctypes.byref(k_time), ctypes.byref(u_time)):
                        ft = (c_time.dwHighDateTime << 32) | c_time.dwLowDateTime
                        # Windows FILETIME epoch (1601-01-01) -> Unix epoch (1970-01-01)
                        return round((ft - 116444736000000000) / 10_000_000.0, 6)
                finally:
                    k32.CloseHandle(h)
        except Exception:
            pass
    try:
        import psutil  # type: ignore
        return round(float(psutil.Process(int(pid)).create_time()), 6)
    except Exception:
        return None
