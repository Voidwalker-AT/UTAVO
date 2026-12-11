"""Bounded streaming subprocess runner with Windows Job Object process-tree cleanup (Milestone 7)."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..models.policy import BoundedProcessResult, ExecutionPolicy
from .safety_authority import SafetyDecision, SafetyPolicyEvaluation, TargetClass, evaluate_execution_authority


def _has_reparse_or_symlink_escape(path: Path, allowed_root: Path) -> bool:
    """Detect symlink or Windows reparse-point junction escaping allowed_root."""
    try:
        # Check every component from allowed_root down to path for symlinks/reparse points
        # and verify canonical resolution remains inside allowed_root.
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(allowed_root):
            return True
        cur = path
        while True:
            if cur.is_symlink():
                target = cur.resolve(strict=False)
                if not target.is_relative_to(allowed_root):
                    return True
            if os.name == "nt":
                try:
                    attrs = ctypes.windll.kernel32.GetFileAttributesW(str(cur))
                    # FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
                    if attrs != 0xFFFFFFFF and (attrs & 0x0400):
                        target = cur.resolve(strict=False)
                        if not target.is_relative_to(allowed_root):
                            return True
                except Exception:
                    pass
            if cur == cur.parent or cur.resolve(strict=False) == allowed_root:
                break
            cur = cur.parent
    except OSError:
        return True
    return False


def validate_command_arguments(cmd: List[str]) -> None:
    """Reject malformed commands, NUL bytes, and raw shell-injection payloads at the execution boundary."""
    if not cmd or not isinstance(cmd, list):
        raise ValueError("Command must be a non-empty list of arguments.")
    if not str(cmd[0]).strip():
        raise ValueError("Command executable cannot be empty.")
    for idx, tok in enumerate(cmd):
        if not isinstance(tok, str):
            raise ValueError(f"Command argument at index {idx} must be a string.")
        if "\x00" in tok:
            raise ValueError(f"Command argument at index {idx} contains illegal NUL byte.")
        if idx == 0 and any(ch in tok for ch in (";", "|", "&", "\n", "\r")):
            raise ValueError(f"Executable path contains illegal shell metacharacter: {tok!r}")


def validate_execution_scope(cwd: Path, allowed_working_dir: Optional[str]) -> Path:
    if any(part == ".." for part in cwd.parts):
        # Resolve only after confirming canonical path stays within allowed_working_dir
        if not allowed_working_dir:
            raise ValueError(f"Path traversal '..' rejected without explicit allowed_working_dir: {cwd}")
    resolved_cwd = cwd.resolve()
    if not resolved_cwd.exists() or not resolved_cwd.is_dir():
        raise ValueError(f"Execution working directory does not exist: {resolved_cwd}")
    if allowed_working_dir:
        allowed_root = Path(allowed_working_dir).resolve()
        if not resolved_cwd.is_relative_to(allowed_root):
            raise ValueError(
                f"Execution scope violation: {resolved_cwd} escapes allowed_working_dir {allowed_root}"
            )
        if _has_reparse_or_symlink_escape(cwd, allowed_root):
            raise ValueError(
                f"Execution scope violation: symlink/reparse point escape detected for {cwd}"
            )
    return resolved_cwd


def _read_stream_bounded(stream, max_bytes: int, out_holder: List[Tuple[bytes, bool]]) -> None:
    chunks: List[bytes] = []
    captured = 0
    truncated = False
    try:
        while True:
            data = stream.read(4096)
            if not data:
                break
            if captured < max_bytes:
                remaining = max_bytes - captured
                if len(data) <= remaining:
                    chunks.append(data)
                    captured += len(data)
                else:
                    chunks.append(data[:remaining])
                    captured += remaining
                    truncated = True
            else:
                truncated = True
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    out_holder.append((b"".join(chunks), truncated))


class _WindowsJobObject:
    """Thin ctypes wrapper for Windows Job Objects with KILL_ON_JOB_CLOSE."""

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9

    def __init__(self) -> None:
        self.handle = None
        if os.name != "nt":
            return
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        h = kernel32.CreateJobObjectW(None, None)
        if not h:
            return
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            h,
            self.JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(h)
            return
        self.handle = h

    def assign(self, proc_handle: int) -> bool:
        if not self.handle or os.name != "nt":
            return False
        return bool(ctypes.windll.kernel32.AssignProcessToJobObject(self.handle, wintypes.HANDLE(proc_handle)))

    def terminate_and_close(self) -> bool:
        if not self.handle or os.name != "nt":
            return False
        kernel32 = ctypes.windll.kernel32
        terminated = bool(kernel32.TerminateJobObject(self.handle, 1))
        kernel32.CloseHandle(self.handle)
        self.handle = None
        return terminated

    def close(self) -> None:
        if self.handle and os.name == "nt":
            ctypes.windll.kernel32.CloseHandle(self.handle)
            self.handle = None


def run_bounded_command(
    cmd: List[str],
    cwd: Path,
    policy: Optional[ExecutionPolicy] = None,
    env: Optional[Dict[str, str]] = None,
    stdin_text: Optional[str] = None,
    *,
    safety_evaluation: Optional[SafetyPolicyEvaluation] = None,
    target_class: Optional[TargetClass] = None,
    target_identifier: Optional[str] = None,
    requested_action: str = "execute",
    explicit_authorization: bool = False,
) -> BoundedProcessResult:
    """Execute a subprocess under strict timeout, output byte limits, scope check, safety gate, and process-tree cleanup.

    Execution-boundary invariant:
    - If argument validation, scope validation, or SafetyAuthority denies execution,
      ValueError or PermissionError is raised BEFORE subprocess.Popen is ever invoked.
    """
    pol = policy or ExecutionPolicy()
    validate_command_arguments(cmd)

    # Enforce SafetyAuthority directly at the execution boundary BEFORE spawning any child process
    effective_eval = safety_evaluation
    if effective_eval is None and target_class is not None:
        effective_eval = evaluate_execution_authority(
            target_class=target_class,
            target_identifier=target_identifier or str(cwd),
            requested_action=requested_action,
            requested_args=cmd[1:],
            explicit_authorization=explicit_authorization,
        )
    if effective_eval is not None and effective_eval.decision not in {
        SafetyDecision.ALLOW,
        SafetyDecision.ALLOW_READ_ONLY,
    }:
        raise PermissionError(
            f"Execution blocked by SafetyAuthority ({effective_eval.decision.value}): {effective_eval.reason}"
        )

    resolved_cwd = validate_execution_scope(cwd, pol.allowed_working_dir)

    t0 = time.monotonic()
    popen_kwargs: Dict[str, object] = {
        "cwd": str(resolved_cwd),
        "env": env,
        "stdin": subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name != "nt" and pol.enforce_process_tree_cleanup:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]

    job: Optional[_WindowsJobObject] = None
    mechanism = "direct_terminate"
    if os.name == "nt" and pol.enforce_process_tree_cleanup:
        job = _WindowsJobObject()
        if job.handle and job.assign(int(proc._handle)):  # type: ignore[attr-defined]
            mechanism = "windows_job_object"
        else:
            job.close()
            job = None
    posix_pgid: Optional[int] = None
    if os.name != "nt" and pol.enforce_process_tree_cleanup:
        mechanism = "posix_process_group"
        posix_pgid = proc.pid

    if stdin_text is not None and proc.stdin is not None:
        def _feed_stdin(pipe, data: bytes) -> None:
            try:
                pipe.write(data)
                pipe.flush()
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        threading.Thread(
            target=_feed_stdin,
            args=(proc.stdin, stdin_text.encode("utf-8", errors="replace")),
            daemon=True,
        ).start()

    out_holder: List[Tuple[bytes, bool]] = []
    err_holder: List[Tuple[bytes, bool]] = []
    t_out = threading.Thread(target=_read_stream_bounded, args=(proc.stdout, pol.max_stdout_bytes, out_holder), daemon=True)
    t_err = threading.Thread(target=_read_stream_bounded, args=(proc.stderr, pol.max_stderr_bytes, err_holder), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    tree_terminated = False
    try:
        proc.wait(timeout=pol.timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        if job is not None:
            tree_terminated = job.terminate_and_close()
        elif posix_pgid is not None:
            try:
                os.killpg(posix_pgid, signal.SIGKILL)
                tree_terminated = True
            except ProcessLookupError:
                tree_terminated = True
            except OSError:
                proc.kill()
                tree_terminated = True
        else:
            proc.kill()
            tree_terminated = True
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass
    finally:
        if job is not None:
            # Closing job handle with KILL_ON_JOB_CLOSE also ensures any lingering grandchild exits
            job.terminate_and_close()
            tree_terminated = True
        elif posix_pgid is not None:
            # Sweep any surviving child/grandchild in the owned process group even if parent exited early
            try:
                os.killpg(posix_pgid, signal.SIGKILL)
                tree_terminated = True
            except ProcessLookupError:
                pass
            except OSError:
                pass

    t_out.join(timeout=3.0)
    t_err.join(timeout=3.0)

    out_bytes, out_trunc = out_holder[0] if out_holder else (b"", False)
    err_bytes, err_trunc = err_holder[0] if err_holder else (b"", False)
    dur_ms = (time.monotonic() - t0) * 1000.0

    return BoundedProcessResult(
        exit_code=None if timed_out else proc.returncode,
        timed_out=timed_out,
        stdout=out_bytes.decode("utf-8", errors="replace"),
        stderr=err_bytes.decode("utf-8", errors="replace"),
        stdout_bytes_captured=len(out_bytes),
        stderr_bytes_captured=len(err_bytes),
        stdout_truncated=out_trunc,
        stderr_truncated=err_trunc,
        duration_ms=dur_ms,
        process_tree_cleanup_mechanism=mechanism,
        process_tree_terminated=tree_terminated,
    )


class ManagedProcessHandle:
    """Shared long-running owned process handle with Windows Job Object / POSIX process-group cleanup."""

    def __init__(
        self,
        cmd: List[str],
        cwd: Path,
        env: Optional[Dict[str, str]] = None,
        allowed_working_dir: Optional[str] = None,
    ) -> None:
        resolved_cwd = validate_execution_scope(cwd, allowed_working_dir)
        popen_kwargs: Dict[str, object] = {
            "cwd": str(resolved_cwd),
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        self.proc: subprocess.Popen[str] = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]
        self._job: Optional[_WindowsJobObject] = None
        self.cleanup_mechanism = "direct_terminate"
        if os.name == "nt":
            job = _WindowsJobObject()
            if job.handle and job.assign(int(self.proc._handle)):  # type: ignore[attr-defined]
                self._job = job
                self.cleanup_mechanism = "windows_job_object"
            else:
                job.close()
        else:
            self.cleanup_mechanism = "posix_process_group"
        self._posix_pgid: Optional[int] = self.proc.pid if os.name != "nt" else None

    @property
    def pid(self) -> int:
        return self.proc.pid

    def poll(self) -> Optional[int]:
        return self.proc.poll()

    def terminate(self, timeout_s: float = 5.0) -> Tuple[bool, Optional[int]]:
        if self.proc.poll() is None:
            if self._job is not None:
                self._job.terminate_and_close()
                self._job = None
            elif self._posix_pgid is not None:
                try:
                    os.killpg(self._posix_pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except OSError:
                    self.proc.terminate()
            else:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                if self._posix_pgid is not None:
                    try:
                        os.killpg(self._posix_pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except OSError:
                        self.proc.kill()
                else:
                    self.proc.kill()
                try:
                    self.proc.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    pass
        if self._job is not None:
            self._job.terminate_and_close()
            self._job = None
        if self._posix_pgid is not None:
            # Guarantee any descendant that ignored SIGTERM or outlived parent is killed
            try:
                os.killpg(self._posix_pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                pass
        return self.proc.poll() is not None, self.proc.returncode
