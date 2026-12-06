"""Shared safe ULVO subprocess execution helpers for UTAVO qualification adapters.

Key invariants:
- Zero shell execution (`shell=False` always); strict safe entrypoint/arg validation.
- Production-side ULVO environment scrubbing (`VIRTUAL_ENV`, `PYTHONPATH`,
  `PYTHONHOME`, `CONDA_PREFIX`, and outer `ULVO\\vault\\environments` PATH entries).
- Bounded per-invocation timeout with targeted process-tree termination
  (`taskkill /PID <pid> /T /F` on Windows, `os.killpg` on POSIX) so child/descendant
  processes spawned by a timed-out target are cleaned up without touching unrelated processes.
- Mixed-stdout ULVO JSON envelope separation that never lets an envelope override
  a non-zero OS exit code to 0.
"""

from enum import Enum
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class UlvoLifecycleMode(str, Enum):
    """Explicit ULVO environment lifecycle contract shared with UTAVO."""

    PERSISTENT = "persistent"
    REUSABLE = "reusable"
    DISPOSABLE = "disposable"


EXECUTION_RECEIPT_SCHEMA_VERSION = "utavo.ulvo_execution_receipt.v1"
LIFECYCLE_MARKER_FILENAME = ".utavo_lifecycle.json"

from ..models.testing import RuntimeIdentity
from .ulvo_pytest_adapter import parse_ulvo_mixed_stdout

_SAFE_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_SAFE_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_FORBIDDEN_CHARS = set(";|&><`$\n\r\x00")
DEFAULT_TIMEOUT_SECONDS = 30.0


def validate_entrypoint(entrypoint: Any) -> Tuple[Optional[List[str]], Optional[str]]:
    """Validate declared entrypoint and return fixed argv prefix or error."""
    if not isinstance(entrypoint, str) or not entrypoint.strip():
        return None, "Missing or empty 'entrypoint' in product verification contract."
    raw = entrypoint.strip()
    if any(ch in _FORBIDDEN_CHARS for ch in raw) or ".." in raw:
        return None, f"Unsafe characters in entrypoint: {raw!r}"
    if raw.startswith("python -m "):
        mod = raw[len("python -m "):].strip()
        if not _SAFE_MODULE_RE.match(mod):
            return None, f"Invalid Python module name in entrypoint: {mod!r}"
        return ["python", "-m", mod], None
    if _SAFE_SCRIPT_RE.match(raw):
        return [raw], None
    return (
        None,
        f"Unsupported entrypoint format '{raw}'; use console script name or 'python -m <module>'.",
    )


def validate_arg_vector(
    args: Any, field_name: str, *, allow_empty: bool = False
) -> Tuple[Optional[List[str]], Optional[str]]:
    """Validate a declared argument vector (fixed list of safe tokens)."""
    if args is None and allow_empty:
        return [], None
    if not isinstance(args, list):
        return None, f"Invalid '{field_name}' list in product contract."
    if not args and not allow_empty:
        return None, f"Missing or empty '{field_name}' list in product contract."
    cleaned: List[str] = []
    for item in args:
        if not isinstance(item, str) or not item or len(item) > 128:
            return None, f"Invalid argument token in '{field_name}': {item!r}"
        if any(ch in _FORBIDDEN_CHARS for ch in item) or ".." in item:
            return None, f"Unsafe characters in '{field_name}' argument: {item!r}"
        cleaned.append(item)
    return cleaned, None


def normalize_win_path(raw: Optional[str]) -> Optional[Path]:
    if not raw:
        return None
    cleaned = raw[4:] if raw.startswith("\\\\?\\") else raw
    try:
        return Path(cleaned).resolve()
    except OSError:
        return Path(cleaned)


def build_sanitized_ulvo_env(ulvo_bin: Optional[str] = None) -> Dict[str, str]:
    """Build a sanitized environment for invoking ULVO so outer venvs never leak into target resolution."""
    env = os.environ.copy()
    for var in ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "CONDA_PREFIX"):
        env.pop(var, None)

    ulvo_dir = str(Path(ulvo_bin).parent).lower() if ulvo_bin else ""
    raw_path = env.get("PATH", "")
    kept: List[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        low = entry.replace("/", "\\").lower()
        if "\\ulvo\\vault\\environments\\" in low:
            continue
        if "\\clean_venv\\" in low or "\\snapshot_venv\\" in low or "\\.venv\\" in low:
            continue
        kept.append(entry)

    if ulvo_bin and ulvo_dir and not any(e.lower() == ulvo_dir for e in kept):
        kept.insert(0, str(Path(ulvo_bin).parent))

    env["PATH"] = os.pathsep.join(kept)
    return env


def capture_source_identity(project_root: Path) -> Dict[str, Any]:
    """Capture available source identity without inventing a Git revision for non-Git directories."""
    git_marker = project_root / ".git"
    if not git_marker.exists():
        return {
            "kind": "non_git_directory",
            "git_head": None,
            "git_dirty": None,
            "note": (
                "Non-Git directory; no Git revision invented. Recorded source identity "
                "does not prove every source byte remained unchanged."
            ),
        }
    try:
        head_proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        stat_proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else None
        dirty = bool(stat_proc.stdout.strip()) if stat_proc.returncode == 0 else None
        return {
            "kind": "git_repository",
            "git_head": head_sha,
            "git_dirty": dirty,
            "note": (
                "Git HEAD and working-tree dirty state at run time; does not "
                "cryptographically prove every untracked/unstaged byte."
            ),
        }
    except (OSError, subprocess.SubprocessError):
        return {
            "kind": "git_unreadable",
            "git_head": None,
            "git_dirty": None,
            "note": "Git metadata present but unreadable at run time.",
        }


def terminate_process_tree(proc: subprocess.Popen[str]) -> Dict[str, Any]:
    """Terminate ONLY `proc` and its descendant process tree (never unrelated processes)."""
    info: Dict[str, Any] = {"pid": proc.pid, "method": "proc.kill"}
    if sys.platform == "win32":
        try:
            tk = subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            info["method"] = "taskkill /T /F"
            info["taskkill_exit_code"] = tk.returncode
        except (OSError, subprocess.SubprocessError) as exc:
            info["taskkill_error"] = str(exc)
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            info["method"] = "os.killpg(SIGKILL)"
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except OSError:
                pass
    return info


def resolve_ulvo_lifecycle(
    project_root: Path,
    explicit_mode: Optional[UlvoLifecycleMode] = None,
) -> Tuple[UlvoLifecycleMode, str]:
    """Resolve the explicit ULVO environment lifecycle mode and its provenance source.

    No path-based heuristics are used: undeclared projects always default conservatively
    to PERSISTENT so temporary worktrees or projects under TEMP are never silently deleted.

    Precedence:
      1. Explicit caller argument (`explicit_mode`)
      2. Explicit environment override (`UTAVO_ULVO_LIFECYCLE`, or legacy `UTAVO_ULVO_KEEP_ENV` / `UTAVO_ULVO_EPHEMERAL`)
      3. Project-level `.utavo_lifecycle.json` marker (`{"lifecycle_mode": "persistent|reusable|disposable"}`)
         — malformed or unsupported markers fail safe to PERSISTENT without crashing.
      4. Conservative default (`PERSISTENT`, `"default_persistent"`)
    """
    if explicit_mode is not None:
        return explicit_mode, "explicit_argument"

    env_mode = os.environ.get("UTAVO_ULVO_LIFECYCLE", "").strip().lower()
    if env_mode:
        if env_mode in {m.value for m in UlvoLifecycleMode}:
            return UlvoLifecycleMode(env_mode), "env_override"
        return UlvoLifecycleMode.PERSISTENT, "malformed_env_safe_default"

    keep_override = os.environ.get("UTAVO_ULVO_KEEP_ENV", "").strip().lower()
    if keep_override in ("1", "true", "yes"):
        return UlvoLifecycleMode.PERSISTENT, "legacy_env_keep"
    ephem_override = os.environ.get("UTAVO_ULVO_EPHEMERAL", "").strip().lower()
    if ephem_override in ("1", "true", "yes"):
        return UlvoLifecycleMode.DISPOSABLE, "legacy_env_ephemeral"

    marker = project_root / LIFECYCLE_MARKER_FILENAME
    if marker.is_file():
        try:
            data = json.loads(marker.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
            raw_val = data.get("lifecycle_mode")
            if not isinstance(raw_val, str):
                return UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
            raw_mode = raw_val.strip().lower()
            if raw_mode in {m.value for m in UlvoLifecycleMode}:
                return UlvoLifecycleMode(raw_mode), "project_marker"
            return UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
        except (OSError, json.JSONDecodeError, ValueError):
            return UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"

    return UlvoLifecycleMode.PERSISTENT, "default_persistent"


def ulvo_keep_env_flags(
    project_root: Path,
    explicit_mode: Optional[UlvoLifecycleMode] = None,
) -> List[str]:
    """Return ['--keep-env'] for persistent/reusable lifecycles, or [] for disposable."""
    mode, _ = resolve_ulvo_lifecycle(project_root, explicit_mode=explicit_mode)
    if mode == UlvoLifecycleMode.DISPOSABLE:
        return []
    return ["--keep-env"]


def build_versioned_execution_receipt(
    *,
    command_argv: List[str],
    lifecycle_mode: UlvoLifecycleMode,
    lifecycle_source: str,
    os_exit_code: Optional[int],
    envelope_exit_code: Optional[int],
    effective_exit_code: Optional[int],
    ulvo_envelope: Optional[Dict[str, Any]],
    timed_out: bool,
    launch_error: Optional[str],
    cleanup_result: Optional[Dict[str, Any]],
    duration_ms: float,
    stdout_path: str,
    stderr_path: str,
) -> Dict[str, Any]:
    """Build a versioned ULVO-UTAVO execution receipt separating target output from authoritative OS/ULVO metadata."""
    trust_warning: Optional[str] = None
    if isinstance(ulvo_envelope, dict):
        if os_exit_code is not None and os_exit_code != 0 and envelope_exit_code == 0:
            trust_warning = (
                "spoofed_or_conflicting_envelope: OS exit code is non-zero while parsed JSON reported exit_code=0; "
                "OS exit code enforced as authoritative."
            )
    if launch_error:
        status = "launch_error"
    elif timed_out:
        status = "timed_out"
    elif effective_exit_code == 0:
        status = "ok"
    else:
        status = "target_failed"

    env_meta = ulvo_envelope if isinstance(ulvo_envelope, dict) else {}
    return {
        "receipt_schema_version": EXECUTION_RECEIPT_SCHEMA_VERSION,
        "lifecycle_mode": lifecycle_mode.value,
        "lifecycle_source": lifecycle_source,
        "command_argv": list(command_argv),
        "ulvo_status": status,
        "os_exit_code": os_exit_code,
        "envelope_exit_code": envelope_exit_code,
        "effective_exit_code": effective_exit_code,
        "runtime_identity": env_meta.get("runtime") or env_meta.get("python_version"),
        "environment_identity": env_meta.get("environment_id") or env_meta.get("env_id"),
        "timed_out": timed_out,
        "launch_error": launch_error,
        "cleanup_result": cleanup_result,
        "envelope_trust_warning": trust_warning,
        "duration_ms": round(duration_ms, 2),
        "stdout_path": stdout_path,
        "stderr_path": stderr_path,
    }


def run_ulvo_command(
    *,
    ulvo_bin: str,
    ulvo_env: Dict[str, str],
    resolved_root: Path,
    target_argv: List[str],
    evidence_dir: Path,
    artifact_prefix: str,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    stdin_text: Optional[str] = None,
    lifecycle_mode: Optional[UlvoLifecycleMode] = None,
) -> Dict[str, Any]:
    """Run a fixed command inside the target's ULVO environment with explicit lifecycle & versioned receipt."""
    resolved_mode, lifecycle_source = resolve_ulvo_lifecycle(resolved_root, explicit_mode=lifecycle_mode)
    full_argv = [
        str(ulvo_bin),
        "run",
        "--json",
        *([] if resolved_mode == UlvoLifecycleMode.DISPOSABLE else ["--keep-env"]),
        str(resolved_root),
        *target_argv,
    ]
    stdout_path = evidence_dir / f"{artifact_prefix}.stdout.log"
    stderr_path = evidence_dir / f"{artifact_prefix}.stderr.log"
    meta_path = evidence_dir / f"{artifact_prefix}.ulvo_meta.json"

    from ..models.policy import ExecutionPolicy
    from .process_control import run_bounded_command

    t0 = time.monotonic()
    pol = ExecutionPolicy(
        timeout_seconds=timeout_seconds,
        max_stdout_bytes=2 * 1024 * 1024,
        max_stderr_bytes=1 * 1024 * 1024,
        enforce_process_tree_cleanup=True,
    )
    try:
        bres = run_bounded_command(
            full_argv,
            cwd=resolved_root,
            policy=pol,
            env=ulvo_env,
            stdin_text=stdin_text,
        )
        raw_stdout = bres.stdout
        raw_stderr = bres.stderr
        if bres.timed_out:
            cleanup_info = {
                "method": bres.process_tree_cleanup_mechanism,
                "terminated": bres.process_tree_terminated,
                "stdout_truncated": bres.stdout_truncated,
                "stderr_truncated": bres.stderr_truncated,
            }
            stdout_path.write_text(raw_stdout, encoding="utf-8")
            stderr_path.write_text(raw_stderr, encoding="utf-8")
            meta = {
                "timed_out": True,
                "timeout_seconds": timeout_seconds,
                "command_argv": full_argv,
                "tree_cleanup": cleanup_info,
                "stdout_truncated": bres.stdout_truncated,
                "stderr_truncated": bres.stderr_truncated,
            }
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            return {
                "command_argv": full_argv,
                "exit_code": None,
                "process_exit_code": None,
                "envelope_exit_code": None,
                "duration_ms": bres.duration_ms,
                "stdout": raw_stdout,
                "stderr": raw_stderr,
                "stdout_truncated": bres.stdout_truncated,
                "stderr_truncated": bres.stderr_truncated,
                "stdout_path": str(stdout_path),
                "stderr_path": str(stderr_path),
                "meta_path": str(meta_path),
                "ulvo_envelope": None,
                "timed_out": True,
                "launch_error": (
                    f"Invocation timed out after {timeout_seconds:.1f}s; "
                    f"process tree terminated ({cleanup_info.get('method')})."
                ),
                "tree_cleanup": cleanup_info,
            }
        # Mirror original proc.returncode variable for downstream envelope parsing
        class _ProcProxy:
            returncode = bres.exit_code

        proc = _ProcProxy()  # type: ignore[assignment]
    except OSError as exc:
        dur_ms = (time.monotonic() - t0) * 1000.0
        meta = {"launch_error": str(exc), "command_argv": full_argv}
        stdout_path.write_text("", encoding="utf-8")
        stderr_path.write_text(str(exc), encoding="utf-8")
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return {
            "command_argv": full_argv,
            "exit_code": None,
            "process_exit_code": None,
            "envelope_exit_code": None,
            "duration_ms": dur_ms,
            "stdout": "",
            "stderr": str(exc),
            "stdout_path": str(stdout_path),
            "stderr_path": str(stderr_path),
            "meta_path": str(meta_path),
            "ulvo_envelope": None,
            "timed_out": False,
            "launch_error": f"Failed to launch ULVO process: {exc}",
        }

    dur_ms = (time.monotonic() - t0) * 1000.0
    clean_stdout, envelope = parse_ulvo_mixed_stdout(raw_stdout or "")

    # Never allow a parsed envelope to override a non-zero OS exit code to 0
    os_rc = proc.returncode
    env_rc = envelope.get("exit_code") if isinstance(envelope, dict) else None
    if os_rc != 0:
        effective_rc = os_rc
    elif isinstance(env_rc, int) and env_rc != 0:
        effective_rc = env_rc
    else:
        effective_rc = os_rc

    stdout_path.write_text(clean_stdout, encoding="utf-8")
    stderr_path.write_text(raw_stderr or "", encoding="utf-8")
    receipt = build_versioned_execution_receipt(
        command_argv=full_argv,
        lifecycle_mode=resolved_mode,
        lifecycle_source=lifecycle_source,
        os_exit_code=os_rc,
        envelope_exit_code=env_rc,
        effective_exit_code=effective_rc,
        ulvo_envelope=envelope,
        timed_out=False,
        launch_error=None,
        cleanup_result=None,
        duration_ms=dur_ms,
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
    )
    meta_payload = {
        **receipt,
        "ulvo_envelope": envelope,
    }
    meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")
    return {
        "command_argv": full_argv,
        "exit_code": effective_rc,
        "process_exit_code": os_rc,
        "envelope_exit_code": env_rc,
        "duration_ms": dur_ms,
        "stdout": clean_stdout,
        "stderr": raw_stderr or "",
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "meta_path": str(meta_path),
        "ulvo_envelope": envelope,
        "execution_receipt": receipt,
        "lifecycle_mode": resolved_mode.value,
        "lifecycle_source": lifecycle_source,
        "timed_out": False,
        "launch_error": None,
    }


def resolve_ulvo_runtime(
    *,
    ulvo_bin: str,
    ulvo_env: Dict[str, str],
    resolved_root: Path,
    evidence_dir: Path,
    runner_name: str,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> Tuple[RuntimeIdentity, Dict[str, Any], Optional[str], Optional[Path], Dict[str, str]]:
    """Probe the target project's ULVO runtime environment and return RuntimeIdentity."""
    probe_code = (
        "import json,os,sys; "
        "print(json.dumps({'executable': sys.executable, 'version': sys.version.split()[0], "
        "'prefix': sys.prefix, 'cwd': os.getcwd()}))"
    )
    res = run_ulvo_command(
        ulvo_bin=ulvo_bin,
        ulvo_env=ulvo_env,
        resolved_root=resolved_root,
        target_argv=["python", "-c", probe_code],
        evidence_dir=evidence_dir,
        artifact_prefix="ulvo_runtime_probe",
        timeout_seconds=timeout_seconds,
    )
    paths = {
        "stdout": res["stdout_path"],
        "stderr": res["stderr_path"],
        "meta": res["meta_path"],
    }
    envelope = res["ulvo_envelope"] or {}
    if res["timed_out"] or res["launch_error"]:
        rt = RuntimeIdentity(runner_name=runner_name, working_dir=str(resolved_root))
        return (
            rt,
            {"timed_out": res["timed_out"], "ulvo_envelope": envelope},
            res["launch_error"],
            None,
            paths,
        )

    if res["exit_code"] != 0:
        err = (
            f"ULVO runtime probe exited {res['exit_code']}: "
            f"{(res['stderr'] or res['stdout']).strip()[:300]}"
        )
        rt = RuntimeIdentity(runner_name=runner_name, working_dir=str(resolved_root))
        return (
            rt,
            {"ulvo_envelope": envelope, "probe_exit_code": res["exit_code"]},
            err,
            None,
            paths,
        )

    try:
        probe_data = json.loads(res["stdout"].strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        err = f"ULVO runtime probe did not return valid JSON metadata: {exc}"
        rt = RuntimeIdentity(runner_name=runner_name, working_dir=str(resolved_root))
        return rt, {"ulvo_envelope": envelope}, err, None, paths

    ulvo_env_dir = normalize_win_path(probe_data.get("prefix"))
    env_id = envelope.get("environment_id") or (ulvo_env_dir.name if ulvo_env_dir else None)
    rt = RuntimeIdentity(
        runner_name=runner_name,
        environment_id=env_id,
        python_executable=probe_data.get("executable"),
        python_version=probe_data.get("version"),
        working_dir=probe_data.get("cwd") or str(resolved_root),
    )
    return rt, {"ulvo_envelope": envelope, "probe": probe_data}, None, ulvo_env_dir, paths
