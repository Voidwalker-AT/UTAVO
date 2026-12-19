"""Identity-aware owned process-tree observation and cleanup (Windows Toolhelp32 + POSIX fallback)."""

from __future__ import annotations

import ctypes
import os
import signal
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .provenance import get_process_creation_time


def get_process_executable_path(pid: int) -> Optional[str]:
    """Return full executable path for pid via QueryFullProcessImageNameW or /proc."""
    if pid <= 0:
        return None
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = kernel32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return None
        try:
            buf = ctypes.create_unicode_buffer(1024)
            sz = wintypes.DWORD(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                return buf.value
        finally:
            kernel32.CloseHandle(h)
        return None
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


@dataclass
class OwnedProcessIdentity:
    pid: int
    creation_time: Optional[str] = None
    executable_path: Optional[str] = None
    parent_pid: Optional[int] = None
    depth: int = 0
    role: str = "owned"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "creation_time": self.creation_time,
            "executable_path": self.executable_path,
            "parent_pid": self.parent_pid,
            "depth": self.depth,
            "role": self.role,
        }


def snapshot_process_table() -> Dict[int, Dict[str, Any]]:
    """Return {pid: {pid, ppid, name}} using zero-dependency Win32 Toolhelp32 or /proc."""
    table: Dict[int, Dict[str, Any]] = {}
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE_VALUE:
            return table
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                pid = int(entry.th32ProcessID)
                ppid = int(entry.th32ParentProcessID)
                if pid > 0:
                    table[pid] = {
                        "pid": pid,
                        "ppid": ppid,
                        "name": str(entry.szExeFile),
                    }
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
        return table

    # POSIX /proc fallback
    if os.path.isdir("/proc"):
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            try:
                stat_text = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
                rparen = stat_text.rfind(")")
                comm = stat_text[stat_text.find("(") + 1 : rparen]
                fields = stat_text[rparen + 2 :].split()
                ppid = int(fields[1]) if len(fields) > 1 else 0
                table[pid] = {"pid": pid, "ppid": ppid, "name": comm}
            except OSError:
                continue
    return table


def collect_descendant_identities(
    root_pids: List[int],
    *,
    table: Optional[Dict[int, Dict[str, Any]]] = None,
) -> List[OwnedProcessIdentity]:
    """Collect root_pids and all live descendants with creation_time and depth."""
    snap = table if table is not None else snapshot_process_table()
    children_by_ppid: Dict[int, List[int]] = {}
    for pid, info in snap.items():
        ppid = int(info.get("ppid", 0))
        if ppid > 0 and ppid != pid:
            children_by_ppid.setdefault(ppid, []).append(pid)

    visited: Set[int] = set()
    queue: List[Tuple[int, int, str]] = []
    for rp in root_pids:
        if rp > 0 and rp not in visited:
            visited.add(rp)
            queue.append((rp, 0, "root"))

    out: List[OwnedProcessIdentity] = []
    idx = 0
    while idx < len(queue):
        pid, depth, role = queue[idx]
        idx += 1
        info = snap.get(pid)
        if info is not None or depth == 0:
            ctime = get_process_creation_time(pid)
            exe = get_process_executable_path(pid)
            out.append(
                OwnedProcessIdentity(
                    pid=pid,
                    creation_time=ctime,
                    executable_path=exe,
                    parent_pid=int(info["ppid"]) if info else None,
                    depth=depth,
                    role=role,
                )
            )
        for child_pid in children_by_ppid.get(pid, []):
            if child_pid not in visited:
                visited.add(child_pid)
                queue.append((child_pid, depth + 1, "descendant"))
    return out


def verify_process_liveness(
    pid: int,
    expected_creation_time: Optional[str] = None,
) -> str:
    """Identity-aware liveness check.

    Returns one of:
      - "EXITED": process is confirmed not running
      - "PID_REUSED": PID exists but creation_time differs from owned identity
      - "ALIVE_VERIFIED": PID exists and identity matches (or no creation_time was recorded)
      - "UNKNOWN_ACCESS_DENIED": process may exist but handle could not be queried
    """
    if pid <= 0:
        return "EXITED"
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            err = ctypes.get_last_error()
            # ERROR_INVALID_PARAMETER (87) -> process does not exist
            # Check snapshot table to distinguish nonexistent vs access denied
            snap = snapshot_process_table()
            if pid not in snap:
                return "EXITED"
            if err == 5:  # ERROR_ACCESS_DENIED
                return "UNKNOWN_ACCESS_DENIED"
            return "UNKNOWN_ACCESS_DENIED"
        try:
            exit_code = wintypes.DWORD(0)
            if kernel32.GetExitCodeProcess(h, ctypes.byref(exit_code)):
                if int(exit_code.value) != STILL_ACTIVE:
                    return "EXITED"
        finally:
            kernel32.CloseHandle(h)

        if expected_creation_time:
            cur_ctime = get_process_creation_time(pid)
            if cur_ctime is None:
                snap = snapshot_process_table()
                return "EXITED" if pid not in snap else "UNKNOWN_ACCESS_DENIED"
            if cur_ctime != expected_creation_time:
                return "PID_REUSED"
        return "ALIVE_VERIFIED"

    # POSIX
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "EXITED"
    except PermissionError:
        return "UNKNOWN_ACCESS_DENIED"
    if expected_creation_time:
        cur_ctime = get_process_creation_time(pid)
        if cur_ctime and cur_ctime != expected_creation_time:
            return "PID_REUSED"
    return "ALIVE_VERIFIED"


def _terminate_single_verified_process(
    pid: int,
    expected_creation_time: Optional[str],
) -> Tuple[str, Optional[str]]:
    """Terminate a single process ONLY after verifying its identity matches.

    Returns (outcome, error_message) where outcome is one of:
      "TERMINATED", "ALREADY_EXITED", "SKIPPED_PID_REUSED", "ACCESS_DENIED", "FAILED"
    """
    state = verify_process_liveness(pid, expected_creation_time)
    if state == "EXITED":
        return "ALREADY_EXITED", None
    if state == "PID_REUSED":
        return "SKIPPED_PID_REUSED", None
    if state == "UNKNOWN_ACCESS_DENIED":
        return "ACCESS_DENIED", f"Access denied verifying pid={pid}"

    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        h = kernel32.OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            post_state = verify_process_liveness(pid, expected_creation_time)
            if post_state == "EXITED":
                return "ALREADY_EXITED", None
            if post_state == "PID_REUSED":
                return "SKIPPED_PID_REUSED", None
            return "ACCESS_DENIED", f"Could not open pid={pid} for termination"
        try:
            # Re-verify creation time while holding handle to eliminate PID-reuse race
            if expected_creation_time:
                cur_ctime = get_process_creation_time(pid)
                if cur_ctime and cur_ctime != expected_creation_time:
                    return "SKIPPED_PID_REUSED", None
            ok = bool(kernel32.TerminateProcess(h, 1))
            if not ok:
                post_state = verify_process_liveness(pid, expected_creation_time)
                if post_state in {"EXITED", "PID_REUSED"}:
                    return "ALREADY_EXITED", None
                return "FAILED", f"TerminateProcess failed for pid={pid}"
            return "TERMINATED", None
        finally:
            kernel32.CloseHandle(h)

    try:
        os.kill(pid, signal.SIGKILL)
        return "TERMINATED", None
    except ProcessLookupError:
        return "ALREADY_EXITED", None
    except PermissionError as exc:
        return "ACCESS_DENIED", str(exc)


def terminate_owned_process_tree(
    owned_identities: Dict[int, OwnedProcessIdentity],
    *,
    managed_handles: Optional[List[Any]] = None,
    graceful_close_fn: Optional[Callable[[], None]] = None,
    graceful_wait_s: float = 1.5,
    terminate_timeout_s: float = 5.0,
) -> Dict[str, Any]:
    """Perform bounded, identity-aware bottom-up cleanup of an owned process tree.

    Never kills unrelated processes or PID-reused processes.
    Returns structured cleanup report with:
      - owned_pids_terminated: List[int]
      - residual_pids: List[int]
      - unverified_pids: List[int]
      - pid_reused_skipped: List[int]
      - cleanup_mechanism: str
      - cleanup_state: "CLEANUP_CONFIRMED" | "CLEANUP_FAILED" | "CLEANUP_UNCONFIRMED"
      - errors: List[str]
      - owned_tree_snapshot: List[Dict[str, Any]]
    """
    mechanisms: List[str] = []
    errors: List[str] = []
    terminated_pids: Set[int] = set()
    pid_reused_skipped: Set[int] = set()

    # 1. Snapshot all live descendants of known owned roots before closing
    root_pids = list(owned_identities.keys())
    for h in list(managed_handles or []):
        p = getattr(h, "pid", None)
        if p and int(p) not in root_pids:
            root_pids.append(int(p))
            if int(p) not in owned_identities:
                owned_identities[int(p)] = OwnedProcessIdentity(
                    pid=int(p),
                    creation_time=get_process_creation_time(int(p)),
                    executable_path=get_process_executable_path(int(p)),
                    depth=0,
                    role="managed_handle",
                )

    for desc in collect_descendant_identities(root_pids):
        if desc.pid not in owned_identities:
            owned_identities[desc.pid] = desc
        else:
            existing = owned_identities[desc.pid]
            if existing.creation_time is None and desc.creation_time is not None:
                existing.creation_time = desc.creation_time
            if desc.depth > existing.depth:
                existing.depth = desc.depth

    # 2. Optional graceful close + bounded wait
    if graceful_close_fn is not None and owned_identities:
        try:
            graceful_close_fn()
            mechanisms.append("graceful_window_close")
        except Exception:
            pass
        deadline = time.monotonic() + max(0.0, graceful_wait_s)
        while time.monotonic() < deadline:
            any_alive = False
            for ident in owned_identities.values():
                if verify_process_liveness(ident.pid, ident.creation_time) == "ALIVE_VERIFIED":
                    any_alive = True
                    break
            if not any_alive:
                break
            time.sleep(0.1)

    # 3. Terminate managed handles (Job Object / POSIX process group)
    for h in list(managed_handles or []):
        mech = getattr(h, "cleanup_mechanism", None)
        if mech:
            mechanisms.append(str(mech))
        try:
            ok, _rc = h.terminate(timeout_s=terminate_timeout_s)
            if ok and getattr(h, "pid", None):
                terminated_pids.add(int(h.pid))
        except Exception as exc:
            errors.append(str(exc))

    # 4. Re-discover any remaining descendants spawned before handle termination
    for desc in collect_descendant_identities(list(owned_identities.keys())):
        if desc.pid not in owned_identities:
            owned_identities[desc.pid] = desc

    # 5. Bounded bottom-up identity-aware termination of any still-alive owned descendants/roots
    ordered = sorted(owned_identities.values(), key=lambda x: (-x.depth, x.pid))
    swept_any = False
    for ident in ordered:
        outcome, err = _terminate_single_verified_process(ident.pid, ident.creation_time)
        if outcome == "TERMINATED":
            terminated_pids.add(ident.pid)
            swept_any = True
        elif outcome == "ALREADY_EXITED":
            terminated_pids.add(ident.pid)
        elif outcome == "SKIPPED_PID_REUSED":
            pid_reused_skipped.add(ident.pid)
        elif outcome in {"ACCESS_DENIED", "FAILED"} and err:
            errors.append(err)
    if swept_any:
        mechanisms.append("identity_verified_descendant_sweep")

    # 6. Bounded final liveness verification wait
    verify_deadline = time.monotonic() + min(2.0, max(0.5, terminate_timeout_s))
    residual_pids: List[int] = []
    unverified_pids: List[int] = []
    while True:
        residual_pids = []
        unverified_pids = []
        for ident in ordered:
            st = verify_process_liveness(ident.pid, ident.creation_time)
            if st == "ALIVE_VERIFIED":
                residual_pids.append(ident.pid)
            elif st == "UNKNOWN_ACCESS_DENIED":
                unverified_pids.append(ident.pid)
            elif st == "PID_REUSED":
                pid_reused_skipped.add(ident.pid)
            else:
                terminated_pids.add(ident.pid)
        if not residual_pids or time.monotonic() >= verify_deadline:
            break
        time.sleep(0.1)

    if residual_pids:
        cleanup_state = "CLEANUP_FAILED"
    elif unverified_pids:
        cleanup_state = "CLEANUP_UNCONFIRMED"
    else:
        cleanup_state = "CLEANUP_CONFIRMED"

    return {
        "owned_pids_terminated": sorted(terminated_pids - set(residual_pids) - set(unverified_pids)),
        "residual_pids": sorted(residual_pids),
        "unverified_pids": sorted(unverified_pids),
        "pid_reused_skipped": sorted(pid_reused_skipped),
        "cleanup_mechanism": ",".join(sorted(set(mechanisms))) if mechanisms else "none",
        "cleanup_state": cleanup_state,
        "errors": errors,
        "owned_tree_snapshot": [i.to_dict() for i in ordered],
    }
