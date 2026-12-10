"""ULVO native agent IPC and scoped-session execution client for UTAVO.

Integrates UTAVO with ULVO v1.2.0's authoritative execution surfaces:
  1. Protocol-2 TCP IPC to ``ulvo-agent`` for governance/health status (Ping,
     Status, ReconcileLeases) using the verified ``AgentRequest`` wire schema.
  2. Scoped dynamic execution sessions via ``ulvo --json session start`` /
     ``ulvo session exec --receipt-file ... --execution-id ...`` /
     ``ulvo --json session close`` with native ``ulvo.execution_receipt.v1``
     out-of-band receipts and separated preparation vs. execution timeouts.
  3. Bounded ``ulvo run`` fallback when scoped sessions are unavailable.

Never falls back silently to unmanaged host Python.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


class FailureClassification:
    NONE = "none"
    TARGET_BEHAVIORAL_FAILURE = "target_behavioral_failure"
    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    ENVIRONMENT_PREPARATION_FAILURE = "environment_preparation_failure"
    DEPENDENCY_ACQUISITION_FAILURE = "dependency_acquisition_failure"
    INFRASTRUCTURE_TIMEOUT = "infrastructure_timeout"
    TARGET_EXECUTION_TIMEOUT = "target_execution_timeout"
    UNSUPPORTED_BINDING = "unsupported_binding"
    MISSING_EVIDENCE = "missing_evidence"
    SESSION_ISOLATION_VIOLATION = "session_isolation_violation"


@dataclass
class AgentExecutionResult:
    ok: bool
    transport: str  # "ulvo_cli_session" | "ulvo_cli_run" | "none"
    exit_code: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False
    timeout_source: Optional[str] = None  # "session_preparation" | "target_execution" | None
    failure_classification: str = FailureClassification.NONE
    session_id: Optional[str] = None
    execution_id: Optional[str] = None
    prep_duration_ms: float = 0.0
    exec_duration_ms: float = 0.0
    close_duration_ms: float = 0.0
    receipt: Dict[str, Any] = field(default_factory=dict)


def _normalize_vault_key(p: Path) -> str:
    raw = str(p).replace("\\", "/")
    if raw.startswith("//?/"):
        raw = raw[4:]
    if len(raw) > 3:
        raw = raw.rstrip("/")
    return raw.lower() if os.name == "nt" else raw


def resolve_authoritative_vault_root(explicit_vault: Optional[Path] = None) -> Optional[Path]:
    """Reconcile ULVO_VAULT_ROOT and legacy ULVO_VAULT / ULVO_VAULT_PATH identically to ULVO platform_config.rs."""
    if explicit_vault is not None:
        return Path(explicit_vault)
    env_vars = [
        (name, (os.environ.get(name) or "").strip())
        for name in ("ULVO_VAULT_ROOT", "ULVO_VAULT", "ULVO_VAULT_PATH")
    ]
    present = [(n, Path(v)) for n, v in env_vars if v]
    if present:
        first_name, first_path = present[0]
        first_key = _normalize_vault_key(first_path)
        for other_name, other_path in present[1:]:
            if _normalize_vault_key(other_path) != first_key:
                raise ValueError(
                    f"Conflicting ULVO vault environment variables: {first_name}={first_path} vs {other_name}={other_path}"
                )
        return first_path
    cfg_root = os.environ.get("ULVO_CONFIG_ROOT")
    if not cfg_root and os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            cfg_root = str(Path(local_app) / "ULVO")
    if cfg_root:
        pref_file = Path(cfg_root) / "preferences.json"
        if pref_file.is_file():
            try:
                data = json.loads(pref_file.read_text(encoding="utf-8"))
                vp = data.get("vault_path")
                if vp:
                    return Path(vp)
            except Exception as exc:
                raise ValueError(f"Invalid ULVO user preferences at {pref_file}: {exc}") from exc
    return None


def _discover_agent_connection(vault_root: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    candidates: List[Path] = []
    auth_vault = resolve_authoritative_vault_root(vault_root)
    if auth_vault is not None:
        candidates.append(auth_vault)
    ulvo_bin = os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
    if ulvo_bin:
        bp = Path(ulvo_bin).resolve()
        candidates.append(bp.parent.parent / "vault")
    candidates.append(Path.home() / ".ulvo" / "vault")

    seen: set[str] = set()
    for base in candidates:
        key = str(base)
        if key in seen:
            continue
        seen.add(key)
        for sub in (base, base / "state", base / "agent"):
            meta_file = sub / "agent.instance.json"
            token_file = sub / "agent.token"
            if meta_file.exists() and token_file.exists():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    tok = token_file.read_text(encoding="utf-8").strip()
                    port = int(meta.get("port") or 0)
                    if int(meta.get("protocol") or 0) == 2 and port > 0 and tok:
                        return {
                            "host": "127.0.0.1",
                            "port": port,
                            "token": tok,
                            "instance_id": str(meta.get("instance_id") or ""),
                            "vault_root": str(meta.get("vault_root") or base),
                        }
                except Exception:
                    continue
    return None


class UlvoNativeAgentClient:
    """Client for ULVO Protocol-2 governance IPC and scoped execution sessions."""

    def __init__(
        self,
        ulvo_bin: Optional[str] = None,
        vault_root: Optional[Path] = None,
        connect_timeout: float = 2.0,
    ) -> None:
        self.ulvo_bin = ulvo_bin or os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
        self.vault_root = vault_root
        self.connect_timeout = connect_timeout
        self._conn = _discover_agent_connection(vault_root)

    def _rpc(self, action: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Dict[str, Any]:
        if not self._conn:
            raise ConnectionError("No active ULVO Protocol-2 agent metadata found")
        action_obj: Dict[str, Any] = {"action": action}
        if payload is not None:
            action_obj["payload"] = payload
        req: Dict[str, Any] = {
            "auth_token": self._conn["token"],
            "action": action_obj,
        }
        if self._conn.get("instance_id"):
            req["expected_instance"] = self._conn["instance_id"]
        raw = json.dumps(req).encode("utf-8") + b"\n"
        with socket.create_connection((self._conn["host"], self._conn["port"]), timeout=self.connect_timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(raw)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            chunks: List[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        text = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not text:
            raise RuntimeError("Empty response from ULVO agent")
        return json.loads(text)

    def is_agent_available(self) -> bool:
        if not self._conn:
            return False
        try:
            resp = self._rpc("ping", None, timeout=3.0)
            return bool(resp.get("success"))
        except Exception:
            return False

    def agent_status(self) -> Optional[Dict[str, Any]]:
        if not self._conn:
            return None
        try:
            resp = self._rpc("status", None, timeout=5.0)
            return resp if resp.get("success") else None
        except Exception:
            return None

    def classify_prep_error(self, stderr: str, timed_out: bool) -> str:
        if timed_out:
            return FailureClassification.INFRASTRUCTURE_TIMEOUT
        low = (stderr or "").lower()
        if any(tok in low for tok in ("download", "network", "could not find a version", "no matching distribution", "wheel", "index", "resolve dependencies", "pypi", "tls", "ssl")):
            return FailureClassification.DEPENDENCY_ACQUISITION_FAILURE
        if any(tok in low for tok in ("not found", "no such file", "missing runtime", "python runtime")):
            return FailureClassification.RUNTIME_UNAVAILABLE
        return FailureClassification.ENVIRONMENT_PREPARATION_FAILURE

    def _base_ulvo_args(self) -> List[str]:
        args = [self.ulvo_bin or "ulvo"]
        if self.vault_root is not None:
            args.extend(["--vault-root", str(self.vault_root)])
        return args

    @staticmethod
    def _norm_path(p: str | Path) -> str:
        s = str(p)
        if s.startswith("\\\\?\\"):
            s = s[4:]
        return os.path.normcase(os.path.realpath(s))

    def list_sessions(self, timeout_seconds: float = 15.0) -> List[Dict[str, Any]]:
        cmd = self._base_ulvo_args() + ["--json", "session", "ls"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
        if proc.returncode != 0:
            return []
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
        return data if isinstance(data, list) else data.get("sessions", [])

    def validate_session_binding(
        self,
        session_id: str,
        project_root: Path,
        expected_spec_hash: Optional[str] = None,
        expected_portable_spec_hash: Optional[str] = None,
        expected_runtime_executable: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Strictly validate that an existing ULVO session is active and bound to the exact target project."""
        sessions = self.list_sessions()
        match = next((s for s in sessions if str(s.get("session_id") or "") == session_id), None)
        if match is None:
            return {"ok": False, "reason": f"Stale or unknown ULVO session ID: {session_id}"}
        if str(match.get("status") or "").upper() != "ACTIVE":
            return {"ok": False, "reason": f"ULVO session {session_id} is not ACTIVE (status={match.get('status')})"}
        sess_root = self._norm_path(str(match.get("project_root") or ""))
        target_root = self._norm_path(project_root)
        if sess_root != target_root:
            return {
                "ok": False,
                "reason": f"Cross-project session reuse rejected: session {session_id} belongs to {sess_root}, not {target_root}",
            }
        if expected_spec_hash and str(match.get("spec_hash") or "") != expected_spec_hash:
            return {"ok": False, "reason": f"Session spec_hash mismatch for {session_id}"}
        if expected_portable_spec_hash and str(match.get("portable_spec_hash") or "") != expected_portable_spec_hash:
            return {"ok": False, "reason": f"Session portable_spec_hash mismatch for {session_id}"}
        if expected_runtime_executable:
            if self._norm_path(str(match.get("runtime_executable") or "")) != self._norm_path(expected_runtime_executable):
                return {"ok": False, "reason": f"Session runtime_executable mismatch for {session_id}"}
        return {"ok": True, "session": match}

    def start_session(self, project_root: Path, prep_timeout_seconds: float = 180.0) -> Dict[str, Any]:
        t0 = time.perf_counter()
        cmd = self._base_ulvo_args() + ["--json", "session", "start", str(project_root)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=prep_timeout_seconds)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()
                return {"ok": False, "prep_duration_ms": elapsed, "stderr": err, "timed_out": False, "classification": self.classify_prep_error(err, False)}
            raw_out = proc.stdout.strip()
            try:
                data = json.loads(raw_out)
            except json.JSONDecodeError:
                idx = raw_out.find("{")
                data = json.loads(raw_out[idx:]) if idx >= 0 else {}
            sid = data.get("session_id")
            if not sid:
                return {"ok": False, "prep_duration_ms": elapsed, "stderr": "session start returned no session_id", "timed_out": False, "classification": FailureClassification.ENVIRONMENT_PREPARATION_FAILURE}
            return {"ok": True, "session_id": str(sid), "prep_duration_ms": elapsed, "meta": data}
        except subprocess.TimeoutExpired:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return {"ok": False, "prep_duration_ms": elapsed, "stderr": f"ULVO session start timed out after {prep_timeout_seconds:.0f}s.", "timed_out": True, "classification": FailureClassification.INFRASTRUCTURE_TIMEOUT}

    def close_session(self, session_id: str, timeout_seconds: float = 60.0) -> float:
        t0 = time.perf_counter()
        cmd = self._base_ulvo_args() + ["--json", "session", "close", session_id]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
        except Exception:
            pass
        return (time.perf_counter() - t0) * 1000.0

    def run_scoped_probes(
        self,
        project_root: Path,
        commands: List[List[str]],
        prep_timeout_seconds: float = 180.0,
        exec_timeout_seconds: float = 150.0,
        reuse_session_id: Optional[str] = None,
    ) -> List[AgentExecutionResult]:
        """Run one or more commands inside a single ULVO scoped session with native receipts."""
        if not self.ulvo_bin or not Path(self.ulvo_bin).exists():
            return [
                AgentExecutionResult(
                    ok=False,
                    transport="none",
                    exit_code=None,
                    stdout="",
                    stderr="ULVO executable is not available on PATH or UTAVO_CANDIDATE_ULVO.",
                    failure_classification=FailureClassification.RUNTIME_UNAVAILABLE,
                )
                for _ in commands
            ]

        # Cross-project global env session reuse is strictly prohibited; only explicit caller-bound session_id is validated.
        active_reuse = reuse_session_id
        cli_results = self._run_via_cli_session(
            project_root=project_root,
            commands=commands,
            prep_timeout_seconds=prep_timeout_seconds,
            exec_timeout_seconds=exec_timeout_seconds,
            reuse_session_id=active_reuse,
        )
        if cli_results is not None:
            return cli_results

        return self._run_via_cli_run(
            project_root=project_root,
            commands=commands,
            exec_timeout_seconds=exec_timeout_seconds,
        )

    def _run_via_cli_session(
        self,
        project_root: Path,
        commands: List[List[str]],
        prep_timeout_seconds: float,
        exec_timeout_seconds: float,
        reuse_session_id: Optional[str] = None,
    ) -> Optional[List[AgentExecutionResult]]:
        created_here = False
        prep_ms = 0.0
        session_id = reuse_session_id

        if session_id:
            chk = self.validate_session_binding(session_id=session_id, project_root=project_root)
            if not chk.get("ok"):
                return [
                    AgentExecutionResult(
                        ok=False,
                        transport="ulvo_cli_session",
                        exit_code=None,
                        stdout="",
                        stderr=str(chk.get("reason") or "Session isolation violation"),
                        timed_out=False,
                        failure_classification=FailureClassification.SESSION_ISOLATION_VIOLATION,
                        session_id=session_id,
                    )
                    for _ in commands
                ]
        else:
            started = self.start_session(project_root, prep_timeout_seconds=prep_timeout_seconds)
            prep_ms = float(started.get("prep_duration_ms") or 0.0)
            if not started.get("ok"):
                err = str(started.get("stderr") or "")
                if "unrecognized subcommand" in err.lower():
                    return None
                return [
                    AgentExecutionResult(
                        ok=False,
                        transport="ulvo_cli_session",
                        exit_code=None,
                        stdout="",
                        stderr=err[:500],
                        timed_out=bool(started.get("timed_out")),
                        timeout_source="session_preparation" if started.get("timed_out") else None,
                        failure_classification=str(started.get("classification") or FailureClassification.ENVIRONMENT_PREPARATION_FAILURE),
                        prep_duration_ms=prep_ms,
                    )
                    for _ in commands
                ]
            session_id = str(started["session_id"])
            created_here = True

        results: List[AgentExecutionResult] = []
        try:
            for cmd_argv in commands:
                exec_id = f"utavo-{uuid.uuid4().hex[:16]}"
                t_exec = time.perf_counter()
                with tempfile.TemporaryDirectory(prefix="utavo_ulvo_rcpt_") as rdir:
                    rcpt_path = Path(rdir) / "ulvo_receipt.json"
                    exec_cmd = (
                        self._base_ulvo_args()
                        + [
                            "session",
                            "exec",
                            "--receipt-file",
                            str(rcpt_path),
                            "--execution-id",
                            exec_id,
                            session_id,
                            "--",
                            *cmd_argv,
                        ]
                    )
                    try:
                        proc = subprocess.run(
                            exec_cmd,
                            cwd=str(project_root),
                            capture_output=True,
                            text=True,
                            timeout=exec_timeout_seconds,
                        )
                        exec_ms = (time.perf_counter() - t_exec) * 1000.0
                        native_receipt: Dict[str, Any] = {}
                        if rcpt_path.exists():
                            try:
                                native_receipt = json.loads(rcpt_path.read_text(encoding="utf-8"))
                            except Exception:
                                native_receipt = {}
                        results.append(
                            AgentExecutionResult(
                                ok=(proc.returncode == 0),
                                transport="ulvo_cli_session",
                                exit_code=proc.returncode,
                                stdout=proc.stdout or "",
                                stderr=proc.stderr or "",
                                timed_out=False,
                                failure_classification=FailureClassification.NONE if proc.returncode == 0 else FailureClassification.TARGET_BEHAVIORAL_FAILURE,
                                session_id=session_id,
                                execution_id=exec_id,
                                prep_duration_ms=prep_ms,
                                exec_duration_ms=exec_ms,
                                receipt={
                                    "transport": "ulvo_cli_session",
                                    "session_id": session_id,
                                    "execution_id": exec_id,
                                    "reused_session": not created_here,
                                    "native_ulvo_receipt": native_receipt,
                                },
                            )
                        )
                    except subprocess.TimeoutExpired as exc:
                        exec_ms = (time.perf_counter() - t_exec) * 1000.0
                        err = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
                        results.append(
                            AgentExecutionResult(
                                ok=False,
                                transport="ulvo_cli_session",
                                exit_code=None,
                                stdout=(exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")),
                                stderr=f"Target probe timed out after {exec_timeout_seconds:.0f}s inside ULVO session. {err[:300]}",
                                timed_out=True,
                                timeout_source="target_execution",
                                failure_classification=FailureClassification.TARGET_EXECUTION_TIMEOUT,
                                session_id=session_id,
                                execution_id=exec_id,
                                prep_duration_ms=prep_ms,
                                exec_duration_ms=exec_ms,
                                receipt={"transport": "ulvo_cli_session", "session_id": session_id, "execution_id": exec_id, "timed_out": True},
                            )
                        )
        finally:
            if created_here and session_id:
                close_ms = self.close_session(session_id)
                for r in results:
                    r.close_duration_ms = close_ms
        return results

    def _run_via_cli_run(
        self,
        project_root: Path,
        commands: List[List[str]],
        exec_timeout_seconds: float,
    ) -> List[AgentExecutionResult]:
        results: List[AgentExecutionResult] = []
        for cmd_argv in commands:
            t0 = time.perf_counter()
            run_cmd = self._base_ulvo_args() + ["run", "--", *cmd_argv]
            try:
                proc = subprocess.run(
                    run_cmd,
                    cwd=str(project_root),
                    capture_output=True,
                    text=True,
                    timeout=exec_timeout_seconds,
                )
                elapsed = (time.perf_counter() - t0) * 1000.0
                results.append(
                    AgentExecutionResult(
                        ok=(proc.returncode == 0),
                        transport="ulvo_cli_run",
                        exit_code=proc.returncode,
                        stdout=proc.stdout or "",
                        stderr=proc.stderr or "",
                        timed_out=False,
                        failure_classification=FailureClassification.NONE if proc.returncode == 0 else FailureClassification.TARGET_BEHAVIORAL_FAILURE,
                        exec_duration_ms=elapsed,
                        receipt={"transport": "ulvo_cli_run"},
                    )
                )
            except subprocess.TimeoutExpired as exc:
                elapsed = (time.perf_counter() - t0) * 1000.0
                err = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
                results.append(
                    AgentExecutionResult(
                        ok=False,
                        transport="ulvo_cli_run",
                        exit_code=None,
                        stdout="",
                        stderr=f"ULVO run timed out after {exec_timeout_seconds:.0f}s. {err[:300]}",
                        timed_out=True,
                        timeout_source="session_preparation",
                        failure_classification=FailureClassification.INFRASTRUCTURE_TIMEOUT,
                        exec_duration_ms=elapsed,
                        receipt={"transport": "ulvo_cli_run", "timed_out": True},
                    )
                )
        return results
