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


def validate_execution_scope(cwd: Path, allowed_working_dir: Optional[str]) -> Path:
    resolved_cwd = cwd.resolve()
    if not resolved_cwd.exists() or not resolved_cwd.is_dir():
        raise ValueError(f"Execution working directory does not exist: {resolved_cwd}")
    if allowed_working_dir:
        allowed_root = Path(allowed_working_dir).resolve()
        if not resolved_cwd.is_relative_to(allowed_root):
            raise ValueError(
                f"Execution scope violation: {resolved_cwd} escapes allowed_working_dir {allowed_root}"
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
) -> BoundedProcessResult:
    """Execute a subprocess under strict timeout, output byte limits, scope check, and process-tree cleanup."""
    pol = policy or ExecutionPolicy()
    if not cmd:
        raise ValueError("Command must be a non-empty list of arguments.")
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
    elif os.name != "nt" and pol.enforce_process_tree_cleanup:
        mechanism = "posix_process_group"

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
        elif os.name != "nt" and pol.enforce_process_tree_cleanup:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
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
            elif os.name != "nt":
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                except OSError:
                    self.proc.terminate()
            else:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                if os.name != "nt":
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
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
        return self.proc.poll() is not None, self.proc.returncode
