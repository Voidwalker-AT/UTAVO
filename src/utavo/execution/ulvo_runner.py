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

from contextlib import contextmanager
from contextvars import ContextVar
from enum import Enum
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple


class UlvoLifecycleMode(str, Enum):
    """Explicit ULVO environment lifecycle contract shared with UTAVO."""

    PERSISTENT = "persistent"
    REUSABLE = "reusable"
    DISPOSABLE = "disposable"


EXECUTION_RECEIPT_SCHEMA_VERSION = "utavo.ulvo_execution_receipt.v1"
NATIVE_ULVO_RECEIPT_SCHEMA_VERSION = "ulvo.execution_receipt.v1"
LIFECYCLE_MARKER_FILENAME = ".utavo_lifecycle.json"

_ULVO_CAPABILITIES_CACHE: Dict[str, Dict[str, bool]] = {}
_ACTIVE_SESSIONS: ContextVar[Dict[str, str]] = ContextVar("utavo_active_ulvo_sessions", default={})


def _session_key(project_root: Path) -> str:
    try:
        return str(project_root.resolve()).lower()
    except OSError:
        return str(project_root).lower()


@contextmanager
def scoped_ulvo_session(
    *,
    ulvo_bin: Optional[str],
    ulvo_env: Optional[Dict[str, str]],
    project_root: Path,
    evidence_dir: Path,
    timeout_seconds: float = 120.0,
) -> Iterator[Optional["UlvoExecutionSession"]]:
    """Open ONE scoped ULVO execution session for `project_root` across compatible commands.

    No-op (yields None) if `ulvo_bin` does not support `--session`, if a session for
    `project_root` is already active in this context, or if `project_root` lacks `.ulvo/manifest.toml`.
    Guarantees fail-closed session teardown in `finally:` on success, failure, or timeout.
    """
    resolved_bin = ulvo_bin or shutil.which("ulvo")
    if not resolved_bin or not probe_ulvo_capabilities(resolved_bin)["supports_session"]:
        yield None
        return
    if not (project_root / ".ulvo" / "manifest.toml").is_file():
        yield None
        return
    key = _session_key(project_root)
    current = dict(_ACTIVE_SESSIONS.get({}))
    if key in current:
        yield None
        return

    sess = UlvoExecutionSession(
        ulvo_bin=resolved_bin,
        ulvo_env=ulvo_env if ulvo_env is not None else build_sanitized_ulvo_env(resolved_bin),
        project_root=project_root,
        evidence_dir=evidence_dir,
        timeout_seconds=timeout_seconds,
    )
    try:
        sess.start()
    except Exception:
        # Let normal per-command execution report probe/manifest errors cleanly
        yield None
        return

    current[key] = sess.session_id or ""
    token = _ACTIVE_SESSIONS.set(current)
    try:
        yield sess
    finally:
        _ACTIVE_SESSIONS.reset(token)
        try:
            sess.close()
        except Exception:
            pass


def probe_ulvo_capabilities(ulvo_bin: str) -> Dict[str, bool]:
    """Probe whether the given ULVO binary supports native sessions and out-of-band receipts."""
    key = str(ulvo_bin)
    cached = _ULVO_CAPABILITIES_CACHE.get(key)
    if cached is not None:
        return cached
    caps = {
        "supports_receipt_file": False,
        "supports_session": False,
        "supports_execution_id": False,
    }
    try:
        proc = subprocess.run(
            [key, "run", "--help"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        help_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        caps["supports_receipt_file"] = "--receipt-file" in help_text
        caps["supports_session"] = "--session" in help_text
        caps["supports_execution_id"] = "--execution-id" in help_text
    except (OSError, subprocess.SubprocessError):
        pass
    _ULVO_CAPABILITIES_CACHE[key] = caps
    return caps


def _is_active_process_project(project_root: Path) -> bool:
    """Return True if the current Python interpreter's active ULVO environment belongs to project_root."""
    try:
        resolved_target = project_root.resolve()
    except OSError:
        resolved_target = project_root
    # Check if current sys.prefix has .ulvo_ownership.json pointing to project_root
    try:
        ownership_file = Path(sys.prefix) / ".ulvo_ownership.json"
        if ownership_file.is_file():
            data = json.loads(ownership_file.read_text(encoding="utf-8"))
            owner_proj = normalize_win_path(data.get("project_canonical_path"))
            if owner_proj is not None and owner_proj == resolved_target:
                return True
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    # Also check if this UTAVO source file resides inside project_root
    try:
        here = Path(__file__).resolve()
        if resolved_target == here or resolved_target in here.parents:
            # Only guard when running out of a ULVO-managed venv
            if "ulvo" in str(Path(sys.prefix)).lower() and "environments" in str(Path(sys.prefix)).lower():
                return True
    except OSError:
        pass
    return False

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



_NON_GIT_INCLUDE_EXTS = frozenset({
    ".py", ".toml", ".txt", ".json", ".yml", ".yaml", ".cfg", ".ini",
    ".rs", ".js", ".ts", ".sh", ".ps1", ".sql",
})
_NON_GIT_EXCLUDE_DIRS = frozenset({
    ".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "outputs", "output", "evidence", "runs",
    "checkpoints", "models", "weights", "data", "datasets", "logs",
    "dist", "build", ".utavo_evidence", "ev",
})
_NON_GIT_DEP_FILES = frozenset({
    "requirements.txt", "requirements.lock", "pyproject.toml",
    "environment.yml", "package.json", "cargo.toml", "manifest.toml",
})
_NON_GIT_MAX_FILE_BYTES = 2 * 1024 * 1024


_NON_GIT_CKPT_EXTS = frozenset({".pt", ".pth", ".ckpt", ".onnx", ".safetensors", ".npz"})
_NON_GIT_DATA_EXTS = frozenset({".csv", ".parquet", ".h5", ".hdf5", ".jsonl"})


def _capture_non_git_content_manifest(project_root: Path) -> Dict[str, Any]:
    """Build a deterministic content manifest for non-Git directories without hashing huge binary artifacts.

    Never silently ignores unreadable relevant files or follows symlinks/reparse points.
    Explicitly reports provenance scope, skipped large files, unreadable files, and checkpoint/dataset identities.
    """
    import hashlib
    from datetime import datetime, timezone

    entries: List[str] = []
    included_paths: List[str] = []
    dep_files: List[str] = []
    unreadable_files: List[str] = []
    skipped_large_files: List[str] = []
    skipped_symlinks: List[str] = []
    checkpoint_identities: List[Dict[str, Any]] = []
    dataset_identities: List[Dict[str, Any]] = []
    try:
        for dirpath, dirnames, filenames in os.walk(project_root, followlinks=False):
            kept_dirs = []
            for d in sorted(dirnames):
                if d in _NON_GIT_EXCLUDE_DIRS:
                    continue
                dp = Path(dirpath) / d
                if dp.is_symlink():
                    skipped_symlinks.append(dp.relative_to(project_root).as_posix())
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            base = Path(dirpath)
            for fn in sorted(filenames):
                fp = base / fn
                rel = fp.relative_to(project_root).as_posix()
                if fp.is_symlink():
                    skipped_symlinks.append(rel)
                    continue
                ext = fp.suffix.lower()
                if ext in _NON_GIT_CKPT_EXTS:
                    try:
                        st = fp.stat()
                        checkpoint_identities.append({"path": rel, "size_bytes": st.st_size})
                    except OSError:
                        unreadable_files.append(rel)
                    continue
                if ext in _NON_GIT_DATA_EXTS:
                    try:
                        st = fp.stat()
                        dataset_identities.append({"path": rel, "size_bytes": st.st_size})
                    except OSError:
                        pass
                    continue
                if ext not in _NON_GIT_INCLUDE_EXTS and fn.lower() not in _NON_GIT_DEP_FILES:
                    continue
                try:
                    st = fp.stat()
                    if st.st_size > _NON_GIT_MAX_FILE_BYTES:
                        skipped_large_files.append(rel)
                        continue
                    h = hashlib.sha256(fp.read_bytes()).hexdigest()
                except OSError:
                    unreadable_files.append(rel)
                    continue
                entries.append(f"{rel}\0{h}")
                included_paths.append(rel)
                if fn.lower() in _NON_GIT_DEP_FILES or rel == ".ulvo/manifest.toml":
                    dep_files.append(rel)
    except OSError as exc:
        return {
            "kind": "source_unreadable",
            "source_identity_kind": "source_unreadable",
            "git_head": None,
            "git_dirty": None,
            "manifest_hash": None,
            "provenance_complete": False,
            "note": f"Failed to scan non-Git project root: {exc}",
        }

    if unreadable_files:
        return {
            "kind": "source_unreadable",
            "source_identity_kind": "non_git_content_manifest_incomplete",
            "git_head": None,
            "git_dirty": None,
            "manifest_hash": None,
            "provenance_complete": False,
            "unreadable_files": sorted(unreadable_files)[:50],
            "note": f"Relevant source/config files could not be read ({len(unreadable_files)} file(s)); freshness cannot be claimed.",
        }

    entries.sort()
    manifest_hash = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
    complete = len(unreadable_files) == 0 and len(skipped_large_files) == 0
    return {
        "kind": "non_git_directory",
        "source_identity_kind": "non_git_content_manifest",
        "git_head": None,
        "git_dirty": None,
        "manifest_hash": manifest_hash,
        "file_count": len(included_paths),
        "included_paths": included_paths[:100],
        "dependency_files": sorted(dep_files),
        "excluded_dirs": sorted(_NON_GIT_EXCLUDE_DIRS),
        "unreadable_files": [],
        "skipped_large_files": sorted(skipped_large_files)[:50],
        "skipped_symlinks": sorted(skipped_symlinks)[:50],
        "checkpoint_identities": checkpoint_identities[:50],
        "dataset_identities": dataset_identities[:50],
        "provenance_scope": {
            "mode": "bounded_source_and_config_manifest",
            "complete": complete,
            "max_file_bytes": _NON_GIT_MAX_FILE_BYTES,
            "included_extensions": sorted(_NON_GIT_INCLUDE_EXTS),
        },
        "provenance_complete": complete,
        "snapshot_time": datetime.now(timezone.utc).isoformat(),
        "note": (
            "Deterministic non-Git content manifest over bounded source and configuration files "
            "(excluding logs, evidence, build outputs, symlinks, and multi-MB binary checkpoints/datasets)."
        ),
    }


def source_identities_match(recorded: Optional[Dict[str, Any]], current: Dict[str, Any]) -> bool:
    """Compare recorded vs. current source identity for both clean Git repos and non-Git content manifests."""
    if not recorded or not current:
        return False
    rec_kind = recorded.get("kind")
    cur_kind = current.get("kind")
    if rec_kind == "git_repository" and cur_kind == "git_repository":
        if recorded.get("git_dirty") is not False or current.get("git_dirty") is not False:
            return False
        return bool(recorded.get("git_head")) and recorded.get("git_head") == current.get("git_head")
    if rec_kind == "non_git_directory" and cur_kind == "non_git_directory":
        if recorded.get("unreadable_files") or current.get("unreadable_files"):
            return False
        rec_h = recorded.get("manifest_hash")
        cur_h = current.get("manifest_hash")
        return bool(rec_h) and bool(cur_h) and rec_h == cur_h
    return False


def capture_source_identity(project_root: Path) -> Dict[str, Any]:
    """Capture available source identity without inventing a Git revision for non-Git directories."""
    git_marker = project_root / ".git"
    if not project_root.is_dir():
        return {
            "kind": "source_unreadable",
            "source_identity_kind": "source_unreadable",
            "git_head": None,
            "git_dirty": None,
            "manifest_hash": None,
            "note": "Project root does not exist or is not a readable directory.",
        }
    if not git_marker.exists():
        return _capture_non_git_content_manifest(project_root)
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
    *,
    ulvo_supports_isolated_sessions: bool = False,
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

    Safety guard:
      When targeting the active process's own project under a legacy ULVO binary that shares
      a single permanent `vault/environments/` directory, disposable teardown is blocked
      (`"active_process_env_guard"`) so an outer process's interpreter cannot be deleted mid-run.
    """
    if explicit_mode is not None:
        mode, source = explicit_mode, "explicit_argument"
    else:
        mode, source = UlvoLifecycleMode.PERSISTENT, "default_persistent"
        env_mode = os.environ.get("UTAVO_ULVO_LIFECYCLE", "").strip().lower()
        if env_mode:
            if env_mode in {m.value for m in UlvoLifecycleMode}:
                mode, source = UlvoLifecycleMode(env_mode), "env_override"
            else:
                mode, source = UlvoLifecycleMode.PERSISTENT, "malformed_env_safe_default"
        else:
            keep_override = os.environ.get("UTAVO_ULVO_KEEP_ENV", "").strip().lower()
            ephem_override = os.environ.get("UTAVO_ULVO_EPHEMERAL", "").strip().lower()
            if keep_override in ("1", "true", "yes"):
                mode, source = UlvoLifecycleMode.PERSISTENT, "legacy_env_keep"
            elif ephem_override in ("1", "true", "yes"):
                mode, source = UlvoLifecycleMode.DISPOSABLE, "legacy_env_ephemeral"
            else:
                marker = project_root / LIFECYCLE_MARKER_FILENAME
                if marker.is_file():
                    try:
                        data = json.loads(marker.read_text(encoding="utf-8"))
                        if not isinstance(data, dict):
                            mode, source = UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
                        else:
                            raw_val = data.get("lifecycle_mode")
                            if not isinstance(raw_val, str):
                                mode, source = UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
                            else:
                                raw_mode = raw_val.strip().lower()
                                if raw_mode in {m.value for m in UlvoLifecycleMode}:
                                    mode, source = UlvoLifecycleMode(raw_mode), "project_marker"
                                else:
                                    mode, source = UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"
                    except (OSError, json.JSONDecodeError, ValueError):
                        mode, source = UlvoLifecycleMode.PERSISTENT, "malformed_marker_safe_default"

    if (
        mode == UlvoLifecycleMode.DISPOSABLE
        and not ulvo_supports_isolated_sessions
        and _is_active_process_project(project_root)
    ):
        return UlvoLifecycleMode.PERSISTENT, "active_process_env_guard"

    return mode, source


def active_ulvo_session_id(project_root: Path) -> Optional[str]:
    """Return the active scoped ULVO session_id for `project_root`, if any."""
    sid = _ACTIVE_SESSIONS.get({}).get(_session_key(project_root))
    return sid or None


def ulvo_active_session_flags(project_root: Path) -> List[str]:
    """Return ['--session', sid] when a scoped ULVO session is active for `project_root`."""
    sid = active_ulvo_session_id(project_root)
    return ["--session", sid] if sid else []


def ulvo_keep_env_flags(
    project_root: Path,
    explicit_mode: Optional[UlvoLifecycleMode] = None,
    *,
    ulvo_bin: Optional[str] = None,
) -> List[str]:
    """Return ['--keep-env'] for legacy persistent lifecycles, or [] for dynamic session-scoped execution.

    When the active ULVO binary supports isolated dynamic sessions (`--session`), all UTAVO
    adapters default to dynamic session-scoped execution (`[]`, zero permanent vault accumulation)
    unless persistent mode is explicitly requested via `explicit_mode`, `UTAVO_ULVO_LIFECYCLE=persistent`,
    or `UTAVO_ULVO_KEEP_ENV=1`.
    """
    resolved_bin = ulvo_bin or shutil.which("ulvo")
    supports_sessions = bool(resolved_bin and probe_ulvo_capabilities(resolved_bin)["supports_session"])
    mode, source = resolve_ulvo_lifecycle(
        project_root,
        explicit_mode=explicit_mode,
        ulvo_supports_isolated_sessions=supports_sessions,
    )
    if mode == UlvoLifecycleMode.DISPOSABLE:
        return []
    if supports_sessions and source == "default_persistent":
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
    native_receipt: Optional[Dict[str, Any]] = None,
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
    has_native = (
        isinstance(native_receipt, dict)
        and native_receipt.get("schema_version") == NATIVE_ULVO_RECEIPT_SCHEMA_VERSION
    )
    nat = native_receipt if has_native else {}
    return {
        "receipt_schema_version": EXECUTION_RECEIPT_SCHEMA_VERSION,
        "receipt_source": "native_ulvo_receipt_v1" if has_native else "utavo_legacy_stdout_normalization",
        "native_receipt_schema_version": nat.get("schema_version") if has_native else None,
        "session_id": nat.get("session_id") or env_meta.get("session_id"),
        "instance_id": nat.get("instance_id") or env_meta.get("instance_id"),
        "portable_spec_hash": nat.get("portable_spec_hash") or env_meta.get("portable_spec_hash"),
        "spec_hash": nat.get("spec_hash"),
        "resolved_resources": nat.get("resolved_resources"),
        "lifecycle_mode": lifecycle_mode.value,
        "lifecycle_source": lifecycle_source,
        "command_argv": list(command_argv),
        "ulvo_status": status,
        "os_exit_code": os_exit_code,
        "native_exit_code": nat.get("native_exit_code") if has_native else None,
        "envelope_exit_code": envelope_exit_code,
        "effective_exit_code": effective_exit_code,
        "runtime_identity": nat.get("runtime_executable") or env_meta.get("runtime") or env_meta.get("python_version"),
        "environment_identity": nat.get("instance_id") or env_meta.get("environment_id") or env_meta.get("env_id"),
        "timed_out": timed_out,
        "launch_error": launch_error,
        "cleanup_result": nat.get("cleanup_verdict") if has_native else cleanup_result,
        "retained_instances": nat.get("retained_instances") if has_native else None,
        "retention_reason": nat.get("retention_reason") if has_native else None,
        "envelope_trust_warning": trust_warning,
        "duration_ms": round(duration_ms, 2),
        "materialization_ms": nat.get("materialization_ms") if has_native else None,
        "execution_ms": nat.get("execution_ms") if has_native else None,
        "cleanup_ms": nat.get("cleanup_ms") if has_native else None,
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
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run a fixed command inside the target's ULVO environment with explicit lifecycle & versioned receipt."""
    caps = probe_ulvo_capabilities(ulvo_bin)
    resolved_mode, lifecycle_source = resolve_ulvo_lifecycle(
        resolved_root,
        explicit_mode=lifecycle_mode,
        ulvo_supports_isolated_sessions=caps["supports_session"],
    )
    use_dynamic_session = (
        caps["supports_session"]
        and (resolved_mode == UlvoLifecycleMode.DISPOSABLE or lifecycle_source == "default_persistent")
    )
    if use_dynamic_session and resolved_mode != UlvoLifecycleMode.DISPOSABLE:
        resolved_mode = UlvoLifecycleMode.DISPOSABLE
        lifecycle_source = "dynamic_session_default"

    stdout_path = evidence_dir / f"{artifact_prefix}.stdout.log"
    stderr_path = evidence_dir / f"{artifact_prefix}.stderr.log"
    meta_path = evidence_dir / f"{artifact_prefix}.ulvo_meta.json"
    native_receipt_path = evidence_dir / f"{artifact_prefix}.native_receipt.json"
    expected_execution_id = uuid.uuid4().hex if caps["supports_execution_id"] else None

    extra_flags: List[str] = []
    effective_session_id = session_id or (
        _ACTIVE_SESSIONS.get({}).get(_session_key(resolved_root)) if caps["supports_session"] else None
    )
    if effective_session_id and caps["supports_session"]:
        extra_flags.extend(["--session", effective_session_id])
    elif not use_dynamic_session and resolved_mode != UlvoLifecycleMode.DISPOSABLE:
        extra_flags.append("--keep-env")
    if caps["supports_receipt_file"]:
        extra_flags.extend(["--receipt-file", str(native_receipt_path)])
    if expected_execution_id:
        extra_flags.extend(["--execution-id", expected_execution_id])

    full_argv = [
        str(ulvo_bin),
        "run",
        "--json",
        *extra_flags,
        str(resolved_root),
        *target_argv,
    ]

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

    # Load and strictly validate authoritative out-of-band native ULVO receipt if emitted
    native_receipt: Optional[Dict[str, Any]] = None
    receipt_validation_error: Optional[str] = None
    if native_receipt_path.is_file():
        try:
            loaded = json.loads(native_receipt_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict) or loaded.get("schema_version") != NATIVE_ULVO_RECEIPT_SCHEMA_VERSION:
                receipt_validation_error = "invalid_native_receipt_schema"
            elif expected_execution_id and loaded.get("execution_id") != expected_execution_id:
                receipt_validation_error = (
                    f"stale_or_mismatched_execution_id: expected {expected_execution_id}, "
                    f"got {loaded.get('execution_id')}"
                )
            else:
                native_receipt = loaded
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            receipt_validation_error = f"malformed_native_receipt: {exc}"
            native_receipt = None
    elif caps["supports_receipt_file"]:
        receipt_validation_error = "missing_expected_native_receipt"

    # Never allow a parsed envelope to override a non-zero OS exit code to 0
    os_rc = proc.returncode
    env_rc = envelope.get("exit_code") if isinstance(envelope, dict) else None
    nat_rc = native_receipt.get("native_exit_code") if isinstance(native_receipt, dict) else None
    if os_rc != 0:
        effective_rc = os_rc
    elif isinstance(nat_rc, int) and nat_rc != 0:
        effective_rc = nat_rc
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
        native_receipt=native_receipt,
    )
    meta_payload = {
        **receipt,
        "ulvo_envelope": envelope,
        "native_receipt": native_receipt,
        "receipt_validation_error": receipt_validation_error,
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
        "native_receipt": native_receipt,
        "receipt_validation_error": receipt_validation_error,
        "execution_receipt": receipt,
        "lifecycle_mode": resolved_mode.value,
        "lifecycle_source": lifecycle_source,
        "timed_out": False,
        "launch_error": None,
    }


class UlvoExecutionSession:
    """Scoped multi-command ULVO execution session for temporary dynamic environments.

    Reuses one materialized scratch environment across multiple compatible commands
    and guarantees fail-closed session teardown on context exit without creating
    permanent per-project environments in ULVO's canonical resource vault.
    """

    def __init__(
        self,
        *,
        ulvo_bin: str,
        ulvo_env: Dict[str, str],
        project_root: Path,
        evidence_dir: Path,
        timeout_seconds: float = 120.0,
    ) -> None:
        self.ulvo_bin = str(ulvo_bin)
        self.ulvo_env = dict(ulvo_env)
        self.project_root = project_root
        self.evidence_dir = evidence_dir
        self.timeout_seconds = timeout_seconds
        self.session_id: Optional[str] = None
        self.last_closed_session_id: Optional[str] = None
        self.session_record: Optional[Dict[str, Any]] = None
        self.close_report: Optional[Dict[str, Any]] = None
        self.cleanup_state: str = "PENDING"

    def start(self) -> Dict[str, Any]:
        proc = subprocess.run(
            [self.ulvo_bin, "--json", "session", "start", str(self.project_root)],
            env=self.ulvo_env,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"ulvo session start failed (rc={proc.returncode}): {proc.stderr or proc.stdout}")
        data = json.loads(proc.stdout.strip())
        self.session_record = data
        self.session_id = data["session_id"]
        return data

    def run(
        self,
        target_argv: List[str],
        *,
        artifact_prefix: str,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        stdin_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.session_id:
            raise RuntimeError("UlvoExecutionSession is not started.")
        return run_ulvo_command(
            ulvo_bin=self.ulvo_bin,
            ulvo_env=self.ulvo_env,
            resolved_root=self.project_root,
            target_argv=target_argv,
            evidence_dir=self.evidence_dir,
            artifact_prefix=artifact_prefix,
            timeout_seconds=timeout_seconds,
            stdin_text=stdin_text,
            lifecycle_mode=UlvoLifecycleMode.DISPOSABLE,
            session_id=self.session_id,
        )

    def build_session_exec_argv(self, target_argv: List[str]) -> List[str]:
        if not self.session_id:
            raise RuntimeError("UlvoExecutionSession is not started.")
        return [self.ulvo_bin, "session", "exec", self.session_id, "--", *target_argv]

    def _verify_session_absent(self, sid: str, *, timeout_seconds: float = 15.0) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        """Post-close read-only check via `ulvo --json session ls` (U-03 / L-01)."""
        try:
            proc = subprocess.run(
                [self.ulvo_bin, "--json", "session", "ls"],
                env=self.ulvo_env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except Exception as exc:
            return False, None, f"post-close session ls error: {exc}"
        if proc.returncode != 0:
            return False, None, f"post-close session ls failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        raw = (proc.stdout or "").strip()
        if not raw:
            return True, None, None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return False, None, f"post-close session ls malformed JSON: {exc}"
        sessions = parsed if isinstance(parsed, list) else parsed.get("sessions", []) if isinstance(parsed, dict) else []
        for s in sessions:
            if isinstance(s, dict) and s.get("session_id") == sid:
                return False, s, f"session {sid} still present in ulvo session ls with status={s.get('status')}"
        return True, None, None

    def close(self, *, timeout_seconds: float = 60.0) -> Optional[Dict[str, Any]]:
        """Close the active ULVO session with fail-closed verdict & post-close verification (U-03 / L-01).

        Preserves `self.session_id` whenever close fails, times out, returns malformed JSON,
        reports a non-RECLAIMED_SUCCESS verdict, retains instances, or fails post-close absence check.
        """
        if not self.session_id:
            return self.close_report
        sid = self.session_id
        report: Dict[str, Any] = {
            "session_id": sid,
            "cleanup_state": "CLEANUP_UNCONFIRMED",
            "cleanup_verdict": None,
            "post_close_verified": False,
            "retained_instances": [],
            "retention_reason": None,
            "returncode": None,
            "error": None,
        }
        try:
            proc = subprocess.run(
                [self.ulvo_bin, "--json", "session", "close", sid],
                env=self.ulvo_env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except Exception as exc:
            report["error"] = f"ulvo session close exception: {exc}"
            self.cleanup_state = "CLEANUP_UNCONFIRMED"
            self.close_report = report
            return self.close_report

        report["returncode"] = proc.returncode
        raw_out = (proc.stdout or "").strip()
        raw_err = (proc.stderr or "").strip()
        parsed: Optional[Dict[str, Any]] = None
        if raw_out:
            try:
                loaded = json.loads(raw_out)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError as exc:
                report["error"] = f"malformed close JSON: {exc}"
                report["raw"] = raw_out

        # Handle idempotent retry when session was already reclaimed
        if proc.returncode != 0:
            err_msg = (parsed.get("error") if isinstance(parsed, dict) else None) or raw_err or raw_out
            if err_msg and "not found" in str(err_msg).lower():
                absent, _rec, ls_err = self._verify_session_absent(sid)
                if absent:
                    report["cleanup_verdict"] = "ALREADY_RECLAIMED"
                    report["post_close_verified"] = True
                    report["cleanup_state"] = "CLEANUP_CONFIRMED"
                    self.cleanup_state = "CLEANUP_CONFIRMED"
                    self.last_closed_session_id = sid
                    self.session_id = None
                    self.close_report = report
                    return self.close_report
                report["error"] = ls_err or str(err_msg)
            else:
                report["error"] = f"ulvo session close failed (rc={proc.returncode}): {err_msg}"
            self.cleanup_state = "CLEANUP_UNCONFIRMED"
            self.close_report = report
            return self.close_report

        if parsed is None:
            report["error"] = report["error"] or "ulvo session close returned empty or non-object JSON"
            self.cleanup_state = "CLEANUP_UNCONFIRMED"
            self.close_report = report
            return self.close_report

        verdict = parsed.get("cleanup_verdict")
        retained = parsed.get("retained_instances") or []
        report.update(parsed)
        report["cleanup_verdict"] = verdict
        report["retained_instances"] = list(retained) if isinstance(retained, list) else [retained]
        report["retention_reason"] = parsed.get("retention_reason")

        if verdict != "RECLAIMED_SUCCESS" or len(report["retained_instances"]) > 0:
            report["cleanup_state"] = "CLEANUP_UNCONFIRMED"
            report["error"] = (
                f"unconfirmed ULVO cleanup verdict={verdict!r}, "
                f"retained_instances={report['retained_instances']!r}, "
                f"retention_reason={report['retention_reason']!r}"
            )
            self.cleanup_state = "CLEANUP_UNCONFIRMED"
            self.close_report = report
            return self.close_report

        absent, still_rec, ls_err = self._verify_session_absent(sid)
        report["post_close_verified"] = bool(absent)
        if not absent:
            report["cleanup_state"] = "CLEANUP_UNCONFIRMED"
            report["post_close_session_record"] = still_rec
            report["error"] = ls_err or f"session {sid} still active after close"
            self.cleanup_state = "CLEANUP_UNCONFIRMED"
            self.close_report = report
            return self.close_report

        report["cleanup_state"] = "CLEANUP_CONFIRMED"
        report["error"] = None
        self.cleanup_state = "CLEANUP_CONFIRMED"
        self.last_closed_session_id = sid
        self.session_id = None
        self.close_report = report
        return self.close_report

    def __enter__(self) -> "UlvoExecutionSession":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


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
    native_rec = res.get("native_receipt") or {}
    fallback_dir_id = (
        ulvo_env_dir.parent.name
        if ulvo_env_dir is not None and ulvo_env_dir.name.lower() == "env"
        else (ulvo_env_dir.name if ulvo_env_dir else None)
    )
    env_id = (
        native_rec.get("instance_id")
        or envelope.get("instance_id")
        or envelope.get("environment_id")
        or fallback_dir_id
    )
    spec_hash = native_rec.get("portable_spec_hash") or envelope.get("portable_spec_hash")
    rt = RuntimeIdentity(
        runner_name=runner_name,
        environment_id=env_id,
        python_executable=probe_data.get("executable"),
        python_version=probe_data.get("version"),
        specification_hash=spec_hash,
        working_dir=probe_data.get("cwd") or str(resolved_root),
    )
    return rt, {"ulvo_envelope": envelope, "native_receipt": native_rec or None, "probe": probe_data}, None, ulvo_env_dir, paths
