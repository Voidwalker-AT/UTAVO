"""Authoritative execution-provider boundary for UTAVO v1.1.0+.

Supports standalone native execution (`NativeExecutionProvider`) and optional
ULVO-accelerated execution (`UlvoExecutionProvider`) behind one unified contract,
reusing `process_control.run_bounded_command` and `SafetyAuthority` without
duplicating qualification engines, databases, or safety authorities.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
from uuid import uuid4

from pydantic import BaseModel, Field

from ..models.policy import ExecutionPolicy
from ..models.testing import RuntimeIdentity
from .process_control import (
    run_bounded_command,
    validate_command_arguments,
    validate_execution_scope,
)
from .safety_authority import SafetyDecision, TargetClass, evaluate_execution_authority
from .ulvo_runner import (
    build_sanitized_ulvo_env,
    capture_source_identity,
    probe_ulvo_capabilities,
    run_ulvo_command,
)

NATIVE_RECEIPT_SCHEMA_VERSION = "utavo.native_execution_receipt.v1"
DISPOSABLE_ENV_MARKER = ".utavo_disposable_env.json"
MIN_ULVO_VERSION = (1, 4, 0)
_USER_PROTECTED_ENV_NAMES = frozenset({".venv", "venv", "node_modules", ".conda", "conda", "env"})


class ExecutionMode(str, Enum):
    """Explicit execution-provider selection modes."""

    AUTO = "auto"
    NATIVE = "native"
    ULVO = "ulvo"


class EnvironmentReadiness(str, Enum):
    """Explicit read-only discovery status distinctions."""

    RUNTIME_DISCOVERED = "runtime_discovered"
    RUNTIME_COMPATIBLE = "runtime_compatible"
    ENVIRONMENT_DISCOVERED = "environment_discovered"
    DEPENDENCIES_DECLARED = "dependencies_declared"
    DEPENDENCIES_INSTALLED = "dependencies_installed"
    ENVIRONMENT_VERIFIED = "environment_verified"
    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    UNSUPPORTED_CONFIGURATION = "unsupported_configuration"


class ProviderUnavailableError(RuntimeError):
    """Raised fail-closed when an explicitly requested provider is unavailable or incompatible."""

    def __init__(self, provider: str, reason: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(reason)
        self.provider = provider
        self.reason = reason
        self.details = details or {}


class RuntimeDiscoveryEntry(BaseModel):
    ecosystem: str
    tool: str
    available: bool
    executable: Optional[str] = None
    version: Optional[str] = None
    status: EnvironmentReadiness = EnvironmentReadiness.RUNTIME_UNAVAILABLE


class ProjectEnvironmentEntry(BaseModel):
    ecosystem: str
    kind: str
    path: str
    ownership: str = "user_managed"
    executable: Optional[str] = None
    dependencies_declared: bool = False
    dependencies_installed: bool = False
    manifests: List[str] = Field(default_factory=list)
    status: EnvironmentReadiness = EnvironmentReadiness.ENVIRONMENT_DISCOVERED


class UlvoProbeResult(BaseModel):
    available: bool = False
    compatible: bool = False
    executable: Optional[str] = None
    version: Optional[str] = None
    version_tuple: Optional[List[int]] = None
    capabilities: Dict[str, bool] = Field(default_factory=dict)
    agent_executable: Optional[str] = None
    vault_root: Optional[str] = None
    vault_exists: bool = False
    reason: str = ""


class ProviderSelection(BaseModel):
    requested_mode: ExecutionMode = ExecutionMode.AUTO
    selected_provider: str = "native"  # "native" | "ulvo"
    selection_reason: str = ""
    precedence_source: str = "default"
    ulvo_available: bool = False
    ulvo_compatible: bool = False
    ulvo_version: Optional[str] = None
    ulvo_executable: Optional[str] = None
    native_available: bool = True
    python_executable: Optional[str] = None
    environment_ownership: str = "host_runtime"

    def approval_fingerprint(self) -> str:
        payload = json.dumps(
            {
                "requested_mode": self.requested_mode.value,
                "selected_provider": self.selected_provider,
                "python_executable": self.python_executable or "",
                "ulvo_executable": self.ulvo_executable or "",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class NativeExecutionReceipt(BaseModel):
    """Authoritative structured receipt for native (non-ULVO) execution."""

    schema_version: str = NATIVE_RECEIPT_SCHEMA_VERSION
    execution_id: str = Field(default_factory=lambda: str(uuid4()))
    provider: str = "native"
    executable_path: str
    runtime_identity: Dict[str, Any] = Field(default_factory=dict)
    project_root: str
    source_identity: Dict[str, Any] = Field(default_factory=dict)
    plan_id: Optional[str] = None
    test_spec_id: Optional[str] = None
    working_dir: str
    started_at: str
    ended_at: str
    duration_ms: float
    exit_code: Optional[int] = None
    timed_out: bool = False
    cancelled: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    process_cleanup_verdict: str = "CLEAN"
    environment_ownership: str = "host_runtime"
    resource_cleanup_verdict: str = "NOT_REQUIRED"
    evidence_limitations: List[str] = Field(
        default_factory=lambda: [
            "Native OS process execution without ULVO canonical vault isolation or OS-level sandboxing.",
            "Does not carry ULVO-native execution receipt guarantees.",
        ]
    )


class ProviderExecutionResult(BaseModel):
    """Provider-neutral structured execution observation."""

    provider: str  # "native" | "ulvo"
    execution_id: str
    command: List[str]
    working_dir: str
    exit_code: Optional[int] = None
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False
    cancelled: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    runtime_identity: RuntimeIdentity
    native_receipt: Optional[NativeExecutionReceipt] = None
    ulvo_receipt: Optional[Dict[str, Any]] = None
    cleanup_verdict: str = "CLEAN"
    environment_ownership: str = "host_runtime"
    error_message: Optional[str] = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_version_tuple(raw: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _safe_probe_version(exe: str, args: Sequence[str] = ("--version",), timeout: float = 4.0) -> Optional[str]:
    try:
        p = subprocess.run(
            [exe, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        out = (p.stdout or "").strip() or (p.stderr or "").strip()
        return out.splitlines()[0].strip()[:120] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


# ---------------------------------------------------------------------------
# Global & Project Configuration + Deterministic Mode Precedence (Phase 3)
# ---------------------------------------------------------------------------

def default_settings_path(settings_dir: Optional[Path] = None) -> Path:
    if settings_dir is not None:
        return Path(settings_dir) / "settings.json"
    env_dir = os.environ.get("UTAVO_CONFIG_DIR")
    if env_dir:
        return Path(env_dir) / "settings.json"
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "UTAVO"
    else:
        base = Path.home() / ".utavo"
    return base / "settings.json"


def load_global_settings(settings_dir: Optional[Path] = None) -> Dict[str, Any]:
    path = default_settings_path(settings_dir)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_global_settings(updates: Dict[str, Any], settings_dir: Optional[Path] = None) -> Path:
    path = default_settings_path(settings_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    current = load_global_settings(settings_dir)
    current.update(updates)
    path.write_text(json.dumps(current, indent=2, sort_keys=True), encoding="utf-8")
    return path


def save_global_provider_setting(mode: ExecutionMode, settings_dir: Optional[Path] = None) -> Path:
    """Persist the global default execution provider mode."""
    return save_global_settings({"execution_provider": mode.value}, settings_dir=settings_dir)


def load_project_provider_config(project_root: Optional[Path]) -> Dict[str, Any]:
    if project_root is None:
        return {}
    cfg_file = Path(project_root) / ".utavo" / "config.json"
    if cfg_file.is_file():
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def normalize_execution_mode(raw: Optional[str | ExecutionMode]) -> Optional[ExecutionMode]:
    if raw is None:
        return None
    if isinstance(raw, ExecutionMode):
        return raw
    val = str(raw).strip().lower()
    if not val:
        return None
    try:
        return ExecutionMode(val)
    except ValueError as exc:
        raise ValueError(f"Invalid execution provider mode '{raw}'. Expected one of: auto, native, ulvo.") from exc


def resolve_execution_mode(
    invocation_mode: Optional[str | ExecutionMode] = None,
    plan_mode: Optional[str | ExecutionMode] = None,
    project_root: Optional[Path] = None,
    settings_dir: Optional[Path] = None,
) -> Tuple[ExecutionMode, str]:
    """Resolve execution mode with deterministic precedence:
    invocation > plan > project_config > environment > global_settings > default(auto).
    """
    m = normalize_execution_mode(invocation_mode)
    if m is not None:
        return m, "invocation"
    m = normalize_execution_mode(plan_mode)
    if m is not None:
        return m, "plan"
    proj_cfg = load_project_provider_config(project_root)
    m = normalize_execution_mode(proj_cfg.get("execution_provider") or proj_cfg.get("provider"))
    if m is not None:
        return m, "project_config"
    env_raw = os.environ.get("UTAVO_EXECUTION_PROVIDER") or os.environ.get("UTAVO_PROVIDER")
    m = normalize_execution_mode(env_raw)
    if m is not None:
        return m, "environment"
    global_cfg = load_global_settings(settings_dir)
    m = normalize_execution_mode(global_cfg.get("execution_provider") or global_cfg.get("provider"))
    if m is not None:
        return m, "global_settings"
    return ExecutionMode.AUTO, "default"


# ---------------------------------------------------------------------------
# Read-Only Runtime & Project Environment Discovery (Phase 4)
# ---------------------------------------------------------------------------

def discover_runtimes(include_versions: bool = True) -> List[RuntimeDiscoveryEntry]:
    """Read-only discovery of conventional host runtimes and toolchains."""
    specs = [
        ("python", "python_current", sys.executable, ("--version",)),
        ("python", "python", shutil.which("python") or shutil.which("python3"), ("--version",)),
        ("python", "py_launcher", shutil.which("py"), ("--version",)),
        ("python", "uv", shutil.which("uv"), ("--version",)),
        ("node", "node", shutil.which("node"), ("--version",)),
        ("node", "npm", shutil.which("npm"), ("--version",)),
        ("node", "pnpm", shutil.which("pnpm"), ("--version",)),
        ("node", "yarn", shutil.which("yarn"), ("--version",)),
        ("node", "tsc", shutil.which("tsc"), ("--version",)),
        ("rust", "cargo", shutil.which("cargo"), ("--version",)),
        ("rust", "rustc", shutil.which("rustc"), ("--version",)),
        ("c_cpp", "gcc", shutil.which("gcc"), ("--version",)),
        ("c_cpp", "clang", shutil.which("clang"), ("--version",)),
        ("c_cpp", "cl", shutil.which("cl"), ()),
        ("c_cpp", "cmake", shutil.which("cmake"), ("--version",)),
        ("java", "java", shutil.which("java"), ("-version",)),
        ("java", "javac", shutil.which("javac"), ("-version",)),
        ("java", "mvn", shutil.which("mvn"), ("--version",)),
        ("java", "gradle", shutil.which("gradle"), ("--version",)),
        ("dotnet", "dotnet", shutil.which("dotnet"), ("--version",)),
        ("go", "go", shutil.which("go"), ("version",)),
    ]
    entries: List[RuntimeDiscoveryEntry] = []
    for eco, tool, exe, args in specs:
        if not exe or not Path(exe).is_file():
            entries.append(
                RuntimeDiscoveryEntry(
                    ecosystem=eco,
                    tool=tool,
                    available=False,
                    status=EnvironmentReadiness.RUNTIME_UNAVAILABLE,
                )
            )
            continue
        ver = _safe_probe_version(exe, args) if (include_versions and args) else None
        status = EnvironmentReadiness.RUNTIME_COMPATIBLE if ver else EnvironmentReadiness.RUNTIME_DISCOVERED
        entries.append(
            RuntimeDiscoveryEntry(
                ecosystem=eco,
                tool=tool,
                available=True,
                executable=str(Path(exe)),
                version=ver,
                status=status,
            )
        )
    return entries


def _venv_python_path(env_dir: Path) -> Optional[Path]:
    candidates = [
        env_dir / "Scripts" / "python.exe",
        env_dir / "bin" / "python",
        env_dir / "bin" / "python3",
        env_dir / "python.exe",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def discover_project_environments(
    project_root: Path,
    explicit_python: Optional[str] = None,
) -> List[ProjectEnvironmentEntry]:
    """Read-only discovery of existing project environments and dependency manifests.
    Never modifies project directories or executes arbitrary activation scripts.
    """
    root = Path(project_root).resolve()
    found: List[ProjectEnvironmentEntry] = []

    # Python manifests
    py_manifests = [
        name for name in ("pyproject.toml", "requirements.txt", "requirements.lock", "uv.lock", "poetry.lock", "setup.py")
        if (root / name).is_file()
    ]
    if explicit_python:
        ep = Path(explicit_python)
        if ep.is_file():
            found.append(
                ProjectEnvironmentEntry(
                    ecosystem="python",
                    kind="explicit_interpreter",
                    path=str(ep.parent),
                    ownership="user_managed",
                    executable=str(ep),
                    dependencies_declared=bool(py_manifests),
                    dependencies_installed=True,
                    manifests=py_manifests,
                    status=EnvironmentReadiness.ENVIRONMENT_DISCOVERED,
                )
            )
    for venv_name in (".venv", "venv"):
        vdir = root / venv_name
        if vdir.is_dir():
            py_exe = _venv_python_path(vdir)
            if py_exe is not None:
                found.append(
                    ProjectEnvironmentEntry(
                        ecosystem="python",
                        kind=f"project_{venv_name.lstrip('.')}",
                        path=str(vdir),
                        ownership="user_managed",
                        executable=str(py_exe),
                        dependencies_declared=bool(py_manifests),
                        dependencies_installed=True,
                        manifests=py_manifests,
                        status=EnvironmentReadiness.DEPENDENCIES_INSTALLED,
                    )
                )
    active_venv = os.environ.get("VIRTUAL_ENV")
    if active_venv and Path(active_venv).is_dir():
        py_exe = _venv_python_path(Path(active_venv))
        if py_exe is not None:
            found.append(
                ProjectEnvironmentEntry(
                    ecosystem="python",
                    kind="activated_venv",
                    path=str(Path(active_venv)),
                    ownership="user_managed",
                    executable=str(py_exe),
                    dependencies_declared=bool(py_manifests),
                    dependencies_installed=True,
                    manifests=py_manifests,
                    status=EnvironmentReadiness.ENVIRONMENT_DISCOVERED,
                )
            )
    conda_prefix = os.environ.get("CONDA_PREFIX")
    if conda_prefix and Path(conda_prefix).is_dir():
        py_exe = _venv_python_path(Path(conda_prefix))
        if py_exe is not None:
            found.append(
                ProjectEnvironmentEntry(
                    ecosystem="python",
                    kind="conda_env",
                    path=str(Path(conda_prefix)),
                    ownership="user_managed",
                    executable=str(py_exe),
                    dependencies_declared=bool(py_manifests),
                    dependencies_installed=True,
                    manifests=py_manifests,
                    status=EnvironmentReadiness.ENVIRONMENT_DISCOVERED,
                )
            )
    if py_manifests and not any(e.ecosystem == "python" for e in found):
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="python",
                kind="host_python",
                path=str(Path(sys.executable).parent),
                ownership="host_runtime",
                executable=sys.executable,
                dependencies_declared=True,
                dependencies_installed=False,
                manifests=py_manifests,
                status=EnvironmentReadiness.DEPENDENCIES_DECLARED,
            )
        )

    # Node.js / TypeScript
    node_manifests = [
        name for name in ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "tsconfig.json")
        if (root / name).is_file()
    ]
    if node_manifests:
        has_nm = (root / "node_modules").is_dir()
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="node",
                kind="node_project",
                path=str(root / "node_modules") if has_nm else str(root),
                ownership="user_managed",
                executable=shutil.which("node"),
                dependencies_declared=True,
                dependencies_installed=has_nm,
                manifests=node_manifests,
                status=EnvironmentReadiness.DEPENDENCIES_INSTALLED if has_nm else EnvironmentReadiness.DEPENDENCIES_DECLARED,
            )
        )

    # Rust
    rust_manifests = [name for name in ("Cargo.toml", "Cargo.lock") if (root / name).is_file()]
    if rust_manifests:
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="rust",
                kind="cargo_workspace",
                path=str(root),
                ownership="user_managed",
                executable=shutil.which("cargo"),
                dependencies_declared=True,
                dependencies_installed=(root / "Cargo.lock").is_file(),
                manifests=rust_manifests,
                status=EnvironmentReadiness.RUNTIME_COMPATIBLE if shutil.which("cargo") else EnvironmentReadiness.RUNTIME_UNAVAILABLE,
            )
        )

    # .NET
    dotnet_manifests = [p.name for p in root.glob("*.csproj")] + [p.name for p in root.glob("*.sln")] + [p.name for p in root.glob("*.slnx")]
    if (root / "global.json").is_file():
        dotnet_manifests.append("global.json")
    if dotnet_manifests:
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="dotnet",
                kind="dotnet_project",
                path=str(root),
                ownership="user_managed",
                executable=shutil.which("dotnet"),
                dependencies_declared=True,
                dependencies_installed=(root / "obj").is_dir(),
                manifests=sorted(set(dotnet_manifests)),
                status=EnvironmentReadiness.RUNTIME_COMPATIBLE if shutil.which("dotnet") else EnvironmentReadiness.RUNTIME_UNAVAILABLE,
            )
        )

    # Go
    go_manifests = [name for name in ("go.mod", "go.sum") if (root / name).is_file()]
    if go_manifests:
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="go",
                kind="go_module",
                path=str(root),
                ownership="user_managed",
                executable=shutil.which("go"),
                dependencies_declared=True,
                dependencies_installed=(root / "go.sum").is_file(),
                manifests=go_manifests,
                status=EnvironmentReadiness.RUNTIME_COMPATIBLE if shutil.which("go") else EnvironmentReadiness.RUNTIME_UNAVAILABLE,
            )
        )

    # Java
    java_manifests = [name for name in ("pom.xml", "build.gradle", "build.gradle.kts") if (root / name).is_file()]
    if java_manifests:
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="java",
                kind="jvm_project",
                path=str(root),
                ownership="user_managed",
                executable=shutil.which("java"),
                dependencies_declared=True,
                dependencies_installed=False,
                manifests=java_manifests,
                status=EnvironmentReadiness.RUNTIME_COMPATIBLE if shutil.which("java") else EnvironmentReadiness.RUNTIME_UNAVAILABLE,
            )
        )

    # C / C++
    cpp_manifests = [name for name in ("CMakeLists.txt", "Makefile", "meson.build") if (root / name).is_file()]
    if cpp_manifests:
        found.append(
            ProjectEnvironmentEntry(
                ecosystem="c_cpp",
                kind="native_build",
                path=str(root),
                ownership="user_managed",
                executable=shutil.which("cmake") or shutil.which("gcc") or shutil.which("clang"),
                dependencies_declared=True,
                dependencies_installed=False,
                manifests=cpp_manifests,
                status=EnvironmentReadiness.RUNTIME_DISCOVERED if (shutil.which("gcc") or shutil.which("clang") or shutil.which("cl")) else EnvironmentReadiness.RUNTIME_UNAVAILABLE,
            )
        )

    return found


# ---------------------------------------------------------------------------
# ULVO Availability & Compatibility Probe
# ---------------------------------------------------------------------------

def detect_ulvo_provider(
    ulvo_bin: Optional[str] = None,
    min_version: Tuple[int, int, int] = MIN_ULVO_VERSION,
) -> UlvoProbeResult:
    """Detect whether a compatible ULVO installation is available (never required)."""
    candidate = (
        ulvo_bin
        or os.environ.get("UTAVO_CANDIDATE_ULVO")
        or os.environ.get("UTAVO_REAL_ULVO")
        or os.environ.get("ULVO_BIN")
        or shutil.which("ulvo")
    )
    if not candidate or not Path(candidate).is_file():
        return UlvoProbeResult(
            available=False,
            compatible=False,
            reason="ULVO executable not found on PATH or environment overrides (optional).",
        )
    ver_line = _safe_probe_version(str(candidate), ("--version",), timeout=5.0)
    if not ver_line:
        return UlvoProbeResult(
            available=False,
            compatible=False,
            executable=str(candidate),
            reason=f"ULVO executable at {candidate} failed to respond to --version.",
        )
    vtuple = _parse_version_tuple(ver_line)
    compatible = vtuple is not None and vtuple >= min_version
    caps = probe_ulvo_capabilities(str(candidate))
    agent_cand = Path(candidate).parent / ("ulvo-agent.exe" if os.name == "nt" else "ulvo-agent")
    vault_root = os.environ.get("ULVO_VAULT_ROOT") or os.environ.get("ULVO_VAULT")
    if not vault_root:
        sibling_vault = Path(candidate).parent.parent / "vault"
        if sibling_vault.is_dir():
            vault_root = str(sibling_vault)
    return UlvoProbeResult(
        available=True,
        compatible=compatible,
        executable=str(candidate),
        version=ver_line,
        version_tuple=list(vtuple) if vtuple else None,
        capabilities=caps,
        agent_executable=str(agent_cand) if agent_cand.is_file() else None,
        vault_root=vault_root,
        vault_exists=bool(vault_root and Path(vault_root).is_dir()),
        reason=(
            f"Compatible ULVO runtime detected ({ver_line})."
            if compatible
            else f"ULVO runtime ({ver_line}) is below minimum compatible version {'.'.join(map(str, min_version))}."
        ),
    )


# ---------------------------------------------------------------------------
# Authoritative Execution Providers (Phase 2, 5, 6, 7)
# ---------------------------------------------------------------------------

class ExecutionProvider:
    """Common contract for NativeExecutionProvider and UlvoExecutionProvider."""

    provider_id: str = "base"

    def capabilities(self) -> Dict[str, Any]:
        raise NotImplementedError

    def execute(
        self,
        cmd: List[str],
        *,
        cwd: Path,
        project_root: Path,
        timeout_seconds: float = 120.0,
        env_overrides: Optional[Dict[str, str]] = None,
        plan_id: Optional[str] = None,
        test_spec_id: Optional[str] = None,
        evidence_dir: Optional[Path] = None,
        explicit_authorization: bool = False,
        target_class: TargetClass = TargetClass.SOURCE_REPO,
    ) -> ProviderExecutionResult:
        raise NotImplementedError


class PythonInterpreterIdentity(BaseModel):
    """Separates selected invocation path from canonical executable & venv approval identity."""

    invocation_path: str
    canonical_executable: str
    venv_root: Optional[str] = None
    ownership: str = "user_managed"
    approval_fingerprint: str


def build_python_interpreter_identity(
    candidate: Path,
    ownership: str = "user_managed",
) -> PythonInterpreterIdentity:
    """Validate and describe a Python interpreter WITHOUT dereferencing venv symlinks for invocation.

    On POSIX/Linux, `.venv/bin/python` is typically a symlink to a shared base Python binary.
    Invoking the dereferenced target loses `pyvenv.cfg` / `sys.prefix` virtual environment semantics.
    We therefore keep `invocation_path` un-dereferenced (absolute normalized path) while recording
    `canonical_executable`, `venv_root`, and an `approval_fingerprint` that uniquely binds both
    the environment and its underlying executable target.
    """
    inv_str = os.path.abspath(str(candidate))
    inv_path = Path(inv_str)
    if not os.path.lexists(inv_str):
        raise ProviderUnavailableError("native", f"Python interpreter not found: {candidate}")
    if not inv_path.is_file():
        raise ProviderUnavailableError(
            "native",
            f"Python interpreter path is broken or not a regular executable file: {candidate}",
        )
    try:
        canonical = str(inv_path.resolve(strict=True))
    except OSError as exc:
        raise ProviderUnavailableError(
            "native",
            f"Python interpreter symlink target is broken or unreadable ({candidate}): {exc}",
        ) from exc

    venv_root: Optional[str] = None
    pyvenv_cfg_hash = ""
    for maybe_root in (inv_path.parent.parent, inv_path.parent):
        cfg = maybe_root / "pyvenv.cfg"
        if cfg.is_file():
            venv_root = os.path.abspath(str(maybe_root))
            try:
                pyvenv_cfg_hash = hashlib.sha256(cfg.read_bytes()).hexdigest()
            except OSError:
                pyvenv_cfg_hash = ""
            break

    fp_payload = json.dumps(
        {
            "invocation_path": inv_str,
            "canonical_executable": canonical,
            "venv_root": venv_root,
            "pyvenv_cfg_sha256": pyvenv_cfg_hash,
            "ownership": ownership,
        },
        sort_keys=True,
    )
    fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()
    return PythonInterpreterIdentity(
        invocation_path=inv_str,
        canonical_executable=canonical,
        venv_root=venv_root,
        ownership=ownership,
        approval_fingerprint=fingerprint,
    )


class NativeExecutionProvider(ExecutionProvider):
    """Standalone OS-supervised execution provider using existing host/project runtimes.

    Never requires or invokes ULVO. Reuses `process_control.run_bounded_command`
    (Windows Job Objects, shell=False, path containment, reparse-point checks,
    bounded output) and `SafetyAuthority`.
    """

    provider_id: str = "native"

    def __init__(self, python_executable: Optional[str] = None):
        self.explicit_python = python_executable

    def capabilities(self) -> Dict[str, Any]:
        return {
            "provider": "native",
            "requires_ulvo": False,
            "supports_process_tree_supervision": True,
            "supports_timeouts": True,
            "supports_bounded_output": True,
            "supports_existing_venv_reuse": True,
            "supports_disposable_python_env": True,
            "supports_ulvo_native_receipts": False,
            "supports_canonical_vault_dedup": False,
            "os_sandbox": False,
        }

    def resolve_python_interpreter_identity(self, project_root: Path) -> PythonInterpreterIdentity:
        """Resolve Python interpreter identity without dereferencing venv symlinks for invocation."""
        if self.explicit_python:
            return build_python_interpreter_identity(Path(self.explicit_python), ownership="user_managed")
        for venv_name in (".venv", "venv"):
            vdir = Path(project_root) / venv_name
            if vdir.is_dir():
                py_exe = _venv_python_path(vdir)
                if py_exe is not None:
                    return build_python_interpreter_identity(py_exe, ownership="user_managed")
        active_venv = os.environ.get("VIRTUAL_ENV")
        if active_venv and Path(active_venv).is_dir():
            py_exe = _venv_python_path(Path(active_venv))
            if py_exe is not None:
                return build_python_interpreter_identity(py_exe, ownership="user_managed")
        return build_python_interpreter_identity(Path(sys.executable), ownership="host_runtime")

    def resolve_python_executable(self, project_root: Path) -> Tuple[str, str]:
        """Resolve Python interpreter invocation path for project_root without modifying project files.
        Returns (python_invocation_path, environment_ownership).
        """
        ident = self.resolve_python_interpreter_identity(project_root)
        return ident.invocation_path, ident.ownership

    def resolve_command(self, cmd: List[str], project_root: Path) -> Tuple[List[str], str]:
        """Resolve leading 'python' or console script inside the selected Python env."""
        if not cmd:
            raise ValueError("Command cannot be empty.")
        py_exe, ownership = self.resolve_python_executable(project_root)
        head = cmd[0]
        if head.lower() in ("python", "python3", "python.exe"):
            return [py_exe, *cmd[1:]], ownership
        # Check if console script exists next to resolved python (e.g. pytest, project script)
        scripts_dir = Path(py_exe).parent
        for cand_name in (head, f"{head}.exe", f"{head}.cmd"):
            cand = scripts_dir / cand_name
            if cand.is_file():
                return [str(cand), *cmd[1:]], ownership
        resolved_on_path = shutil.which(head)
        if resolved_on_path:
            return [resolved_on_path, *cmd[1:]], ownership
        return list(cmd), ownership

    def execute(
        self,
        cmd: List[str],
        *,
        cwd: Path,
        project_root: Path,
        timeout_seconds: float = 120.0,
        env_overrides: Optional[Dict[str, str]] = None,
        plan_id: Optional[str] = None,
        test_spec_id: Optional[str] = None,
        evidence_dir: Optional[Path] = None,
        explicit_authorization: bool = False,
        target_class: TargetClass = TargetClass.SOURCE_REPO,
    ) -> ProviderExecutionResult:
        validate_command_arguments(cmd)
        resolved_root = Path(project_root).resolve()
        resolved_cwd = validate_execution_scope(Path(cwd), str(resolved_root))
        resolved_cmd, ownership = self.resolve_command(cmd, resolved_root)
        validate_command_arguments(resolved_cmd)

        # Enforce SafetyAuthority before spawning
        safety = evaluate_execution_authority(
            target_class=target_class,
            target_identifier=str(resolved_cwd),
            requested_action="execute",
            requested_args=resolved_cmd[1:],
            explicit_authorization=explicit_authorization,
        )
        if safety.decision == SafetyDecision.DENY_MUTATION_BLOCKED:
            raise PermissionError(f"Execution blocked by SafetyAuthority: {safety.reason}")

        env = os.environ.copy()
        if env_overrides:
            env.update(env_overrides)
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.setdefault("PYTHONUTF8", "1")
        # Ensure native mode never leaks ULVO overrides unintentionally
        env["UTAVO_ACTIVE_PROVIDER"] = "native"

        policy = ExecutionPolicy(
            timeout_seconds=timeout_seconds,
            allowed_working_dir=str(resolved_root),
            max_stdout_bytes=1_048_576,
            max_stderr_bytes=1_048_576,
        )
        exec_id = str(uuid4())
        started_at = _utc_now()
        t0 = time.monotonic()
        bounded = run_bounded_command(
            resolved_cmd,
            cwd=resolved_cwd,
            policy=policy,
            env=env,
            target_class=target_class,
            target_identifier=str(resolved_cwd),
            requested_action="execute",
            explicit_authorization=explicit_authorization,
        )
        duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ended_at = _utc_now()

        py_ident = self.resolve_python_interpreter_identity(resolved_root)
        py_exe = py_ident.invocation_path
        py_ver = _safe_probe_version(py_exe, ("--version",), timeout=3.0)
        runtime_id = RuntimeIdentity(
            provider="native",
            environment_ownership=ownership,
            ulvo_version=None,
            environment_id=f"native:{ownership}:{py_ident.approval_fingerprint[:12]}",
            environment_path=py_ident.venv_root or str(Path(py_exe).parent),
            python_executable=py_exe,
            python_version=py_ver,
            runner_name=Path(resolved_cmd[0]).stem,
            working_dir=str(resolved_cwd),
        )
        source_id = capture_source_identity(resolved_root)
        cleanup_verdict = "TERMINATED_ON_TIMEOUT" if bounded.timed_out else "CLEAN"
        receipt = NativeExecutionReceipt(
            execution_id=exec_id,
            executable_path=resolved_cmd[0],
            runtime_identity=runtime_id.model_dump(mode="json"),
            project_root=str(resolved_root),
            source_identity=source_id,
            plan_id=plan_id,
            test_spec_id=test_spec_id,
            working_dir=str(resolved_cwd),
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            exit_code=bounded.exit_code,
            timed_out=bounded.timed_out,
            cancelled=False,
            stdout_truncated=bounded.stdout_truncated,
            stderr_truncated=bounded.stderr_truncated,
            process_cleanup_verdict=cleanup_verdict,
            environment_ownership=ownership,
            resource_cleanup_verdict="NOT_REQUIRED",
        )
        if evidence_dir is not None:
            try:
                Path(evidence_dir).mkdir(parents=True, exist_ok=True)
                (Path(evidence_dir) / f"native_receipt_{exec_id[:8]}.json").write_text(
                    receipt.model_dump_json(indent=2), encoding="utf-8"
                )
            except OSError:
                pass
        return ProviderExecutionResult(
            provider="native",
            execution_id=exec_id,
            command=resolved_cmd,
            working_dir=str(resolved_cwd),
            exit_code=bounded.exit_code,
            stdout=bounded.stdout,
            stderr=bounded.stderr,
            duration_ms=duration_ms,
            timed_out=bounded.timed_out,
            cancelled=False,
            stdout_truncated=bounded.stdout_truncated,
            stderr_truncated=bounded.stderr_truncated,
            runtime_identity=runtime_id,
            native_receipt=receipt,
            ulvo_receipt=None,
            cleanup_verdict=cleanup_verdict,
            environment_ownership=ownership,
            error_message="Execution timed out." if bounded.timed_out else None,
        )

    @contextmanager
    def disposable_python_env(
        self,
        *,
        project_root: Path,
        packages: Sequence[str] = (),
        approved: bool = False,
        retain: bool = False,
    ) -> Iterator[Dict[str, Any]]:
        """Create a uniquely owned temporary Python environment for approved dependency prep.

        Never touches user-owned `.venv`, `venv`, Conda, or `node_modules`.
        Removes ONLY the UTAVO-owned directory proven by DISPOSABLE_ENV_MARKER.
        """
        if not approved:
            raise PermissionError("Creating a UTAVO-owned disposable Python environment requires explicit approval.")
        temp_root = Path(tempfile.mkdtemp(prefix="utavo_disposable_env_"))
        env_dir = temp_root / "env"
        marker_path = temp_root / DISPOSABLE_ENV_MARKER
        marker_data = {
            "owner": "utavo",
            "schema_version": 1,
            "created_at": _utc_now(),
            "project_root": str(Path(project_root).resolve()),
            "disposable": True,
            "retain": retain,
        }
        marker_path.write_text(json.dumps(marker_data, indent=2), encoding="utf-8")
        install_commands: List[List[str]] = []
        try:
            uv_exe = shutil.which("uv")
            if uv_exe:
                create_cmd = [uv_exe, "venv", str(env_dir), "--python", sys.executable]
            else:
                create_cmd = [sys.executable, "-m", "venv", str(env_dir)]
            install_commands.append(create_cmd)
            res = subprocess.run(create_cmd, capture_output=True, text=True, timeout=120, shell=False)
            if res.returncode != 0:
                raise RuntimeError(f"Disposable environment creation failed: {res.stderr.strip() or res.stdout.strip()}")
            py_exe = _venv_python_path(env_dir)
            if py_exe is None:
                raise RuntimeError(f"Python executable missing inside disposable environment: {env_dir}")
            if packages:
                if uv_exe:
                    pkg_cmd = [uv_exe, "pip", "install", "--python", str(py_exe), *packages]
                else:
                    pkg_cmd = [str(py_exe), "-m", "pip", "install", "--no-input", *packages]
                install_commands.append(pkg_cmd)
                pres = subprocess.run(pkg_cmd, capture_output=True, text=True, timeout=300, shell=False)
                if pres.returncode != 0:
                    raise RuntimeError(f"Dependency installation failed: {pres.stderr.strip() or pres.stdout.strip()}")
            yield {
                "temp_root": str(temp_root),
                "env_dir": str(env_dir),
                "python_executable": str(py_exe),
                "ownership": "utavo_disposable",
                "install_commands": install_commands,
                "marker_path": str(marker_path),
            }
        finally:
            if not retain:
                safe_cleanup_disposable_env(temp_root)


def safe_cleanup_disposable_env(temp_root: Path) -> bool:
    """Safely delete ONLY a UTAVO-owned disposable environment proven by marker metadata.
    Unconditionally refuses to delete user `.venv`, `venv`, `node_modules`, or unmarked dirs.
    """
    target = Path(temp_root)
    if not target.exists() or not target.is_dir():
        return False
    if target.name.lower() in _USER_PROTECTED_ENV_NAMES:
        raise PermissionError(f"Refusing to delete protected user directory: {target}")
    marker = target / DISPOSABLE_ENV_MARKER
    if not marker.is_file():
        raise PermissionError(f"Refusing to delete directory lacking UTAVO ownership marker: {target}")
    try:
        meta = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PermissionError(f"Corrupted UTAVO ownership marker in {target}") from exc
    if meta.get("owner") != "utavo" or meta.get("disposable") is not True:
        raise PermissionError(f"Ownership marker in {target} does not authorize disposable cleanup.")
    shutil.rmtree(target, ignore_errors=False)
    return True


class UlvoExecutionProvider(ExecutionProvider):
    """Optional ULVO-accelerated execution provider wrapping `ulvo_runner.py`."""

    provider_id: str = "ulvo"

    def __init__(self, ulvo_bin: str, probe: Optional[UlvoProbeResult] = None):
        self.ulvo_bin = ulvo_bin
        self.probe = probe or detect_ulvo_provider(ulvo_bin)

    def capabilities(self) -> Dict[str, Any]:
        return {
            "provider": "ulvo",
            "requires_ulvo": True,
            "ulvo_executable": self.ulvo_bin,
            "ulvo_version": self.probe.version,
            "supports_process_tree_supervision": True,
            "supports_timeouts": True,
            "supports_bounded_output": True,
            "supports_scoped_sessions": bool(self.probe.capabilities.get("supports_session")),
            "supports_ulvo_native_receipts": bool(self.probe.capabilities.get("supports_receipt_file")),
            "supports_canonical_vault_dedup": True,
            "os_sandbox": False,
        }

    def execute(
        self,
        cmd: List[str],
        *,
        cwd: Path,
        project_root: Path,
        timeout_seconds: float = 120.0,
        env_overrides: Optional[Dict[str, str]] = None,
        plan_id: Optional[str] = None,
        test_spec_id: Optional[str] = None,
        evidence_dir: Optional[Path] = None,
        explicit_authorization: bool = False,
        target_class: TargetClass = TargetClass.SOURCE_REPO,
    ) -> ProviderExecutionResult:
        validate_command_arguments(cmd)
        resolved_root = Path(project_root).resolve()
        resolved_cwd = validate_execution_scope(Path(cwd), str(resolved_root))
        ulvo_env = build_sanitized_ulvo_env(self.ulvo_bin)
        if env_overrides:
            ulvo_env.update(env_overrides)
        owned_ev_dir = evidence_dir is None
        ev_dir = Path(evidence_dir) if evidence_dir is not None else Path(tempfile.mkdtemp(prefix="utavo_ulvo_ev_"))
        ev_dir.mkdir(parents=True, exist_ok=True)
        exec_id = str(uuid4())
        t0 = time.monotonic()
        try:
            res = run_ulvo_command(
                ulvo_bin=self.ulvo_bin,
                ulvo_env=ulvo_env,
                resolved_root=resolved_root,
                target_argv=list(cmd),
                evidence_dir=ev_dir,
                artifact_prefix=f"ulvo_exec_{exec_id[:8]}",
                timeout_seconds=timeout_seconds,
            )
        finally:
            if owned_ev_dir:
                shutil.rmtree(ev_dir, ignore_errors=True)
        duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
        receipt = res.get("native_receipt") or res.get("ulvo_envelope")
        err_msg = res.get("launch_error") or ("ULVO execution timed out." if res.get("timed_out") else None)
        if not err_msg and res.get("exit_code") not in (0, None):
            env_err = (res.get("ulvo_envelope") or {}).get("error")
            if isinstance(env_err, str) and env_err.strip():
                err_msg = env_err.strip()
            else:
                raw_out = (res.get("stdout") or "").strip()
                if raw_out.startswith("{") and raw_out.endswith("}"):
                    try:
                        parsed = json.loads(raw_out)
                        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                            err_msg = parsed["error"].strip()
                    except json.JSONDecodeError:
                        pass
        runtime_id = RuntimeIdentity(
            provider="ulvo",
            environment_ownership="ulvo_managed",
            ulvo_version=self.probe.version,
            environment_id=(receipt or {}).get("instance_id") or (receipt or {}).get("environment_id"),
            environment_path=(receipt or {}).get("environment_path") or (receipt or {}).get("materialized_path"),
            python_executable=(receipt or {}).get("runtime_executable") or (receipt or {}).get("python_executable"),
            runner_name=Path(cmd[0]).stem,
            working_dir=str(resolved_cwd),
        )
        return ProviderExecutionResult(
            provider="ulvo",
            execution_id=exec_id,
            command=list(res.get("command_argv") or cmd),
            working_dir=str(resolved_cwd),
            exit_code=res.get("exit_code"),
            stdout=res.get("stdout", ""),
            stderr=res.get("stderr", ""),
            duration_ms=duration_ms,
            timed_out=bool(res.get("timed_out")),
            cancelled=False,
            runtime_identity=runtime_id,
            native_receipt=None,
            ulvo_receipt=receipt,
            cleanup_verdict=(receipt or {}).get("cleanup_verdict", "CLEAN"),
            environment_ownership="ulvo_managed",
            error_message=err_msg,
        )


def select_execution_provider(
    mode: Optional[str | ExecutionMode] = None,
    *,
    plan_mode: Optional[str | ExecutionMode] = None,
    project_root: Optional[Path] = None,
    ulvo_bin: Optional[str] = None,
    python_executable: Optional[str] = None,
    settings_dir: Optional[Path] = None,
    require_ulvo_manifest: bool = False,
) -> Tuple[ExecutionProvider, ProviderSelection]:
    """Deterministically select NativeExecutionProvider or UlvoExecutionProvider.

    - NATIVE: never probes/launches ULVO; always returns NativeExecutionProvider.
    - ULVO: requires compatible ULVO; fails closed with ProviderUnavailableError.
    - AUTO: prefers compatible ULVO when appropriate (and manifest present if required),
      otherwise selects NativeExecutionProvider and records the exact reason.
    """
    resolved_mode, source = resolve_execution_mode(
        invocation_mode=mode,
        plan_mode=plan_mode,
        project_root=project_root,
        settings_dir=settings_dir,
    )

    if resolved_mode == ExecutionMode.NATIVE:
        provider = NativeExecutionProvider(python_executable=python_executable)
        py_exe, ownership = (
            provider.resolve_python_executable(project_root)
            if project_root is not None
            else (python_executable or sys.executable, "user_managed" if python_executable else "host_runtime")
        )
        return provider, ProviderSelection(
            requested_mode=ExecutionMode.NATIVE,
            selected_provider="native",
            selection_reason="Native execution provider explicitly selected; ULVO not required or invoked.",
            precedence_source=source,
            ulvo_available=False,
            ulvo_compatible=False,
            native_available=True,
            python_executable=py_exe,
            environment_ownership=ownership,
        )

    probe = detect_ulvo_provider(ulvo_bin=ulvo_bin)
    has_manifest = bool(project_root is not None and (Path(project_root) / ".ulvo" / "manifest.toml").is_file())

    if resolved_mode == ExecutionMode.ULVO:
        if not probe.available or not probe.compatible or not probe.executable:
            raise ProviderUnavailableError(
                "ulvo",
                f"Explicit ULVO execution mode cannot proceed: {probe.reason}",
                details=probe.model_dump(mode="json"),
            )
        provider = UlvoExecutionProvider(probe.executable, probe=probe)
        return provider, ProviderSelection(
            requested_mode=ExecutionMode.ULVO,
            selected_provider="ulvo",
            selection_reason=f"ULVO execution provider explicitly selected ({probe.version}).",
            precedence_source=source,
            ulvo_available=True,
            ulvo_compatible=True,
            ulvo_version=probe.version,
            ulvo_executable=probe.executable,
            native_available=True,
            environment_ownership="ulvo_managed",
        )

    # AUTO mode
    if probe.available and probe.compatible and probe.executable and (not require_ulvo_manifest or has_manifest):
        provider = UlvoExecutionProvider(probe.executable, probe=probe)
        return provider, ProviderSelection(
            requested_mode=ExecutionMode.AUTO,
            selected_provider="ulvo",
            selection_reason=f"Auto mode selected compatible ULVO provider ({probe.version}).",
            precedence_source=source,
            ulvo_available=True,
            ulvo_compatible=True,
            ulvo_version=probe.version,
            ulvo_executable=probe.executable,
            native_available=True,
            environment_ownership="ulvo_managed",
        )

    provider = NativeExecutionProvider(python_executable=python_executable)
    py_exe, ownership = (
        provider.resolve_python_executable(project_root)
        if project_root is not None
        else (python_executable or sys.executable, "user_managed" if python_executable else "host_runtime")
    )
    if probe.available and probe.compatible and require_ulvo_manifest and not has_manifest:
        reason = "Auto mode selected native provider because target project has no .ulvo/manifest.toml."
    elif probe.available and not probe.compatible:
        reason = f"Auto mode selected native provider because ULVO is incompatible: {probe.reason}"
    else:
        reason = "Auto mode selected native provider because ULVO is not installed (optional)."
    return provider, ProviderSelection(
        requested_mode=ExecutionMode.AUTO,
        selected_provider="native",
        selection_reason=reason,
        precedence_source=source,
        ulvo_available=probe.available,
        ulvo_compatible=probe.compatible,
        ulvo_version=probe.version,
        ulvo_executable=probe.executable,
        native_available=True,
        python_executable=py_exe,
        environment_ownership=ownership,
    )
