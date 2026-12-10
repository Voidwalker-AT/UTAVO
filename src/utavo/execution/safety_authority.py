"""Execution authority, target-class safety boundaries, and disposable service fixtures."""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pydantic import BaseModel, Field


class TargetClass(str, Enum):
    SOURCE_REPO = "source_repo"
    BLACKBOX_EXECUTABLE = "blackbox_executable"
    INSTALLED_APPLICATION = "installed_application"
    WINDOWS_SERVICE_READONLY = "windows_service_readonly"
    DISPOSABLE_SERVICE_FIXTURE = "disposable_service_fixture"


class SafetyDecision(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_READ_ONLY = "ALLOW_READ_ONLY"
    DENY_MUTATION_BLOCKED = "DENY_MUTATION_BLOCKED"
    REQUIRE_EXPLICIT_AUTHORIZATION = "REQUIRE_EXPLICIT_AUTHORIZATION"


SAFE_INSPECTION_FLAGS = frozenset(
    {"--version", "-v", "-V", "--help", "-h", "version", "help", "doctor", "status", "info", "--json"}
)

MUTATING_OR_DESTRUCTIVE_TOKENS = frozenset(
    {
        "--install",
        "--uninstall",
        "--delete",
        "--remove",
        "--reset",
        "--format",
        "--wipe",
        "--purge",
        "uninstall",
        "delete",
        "remove",
        "stop",
        "start",
        "restart",
        "pause",
        "continue",
        "config",
        "create",
        "kill",
        "rm",
        "del",
    }
)

WINDOWS_SERVICE_READONLY_SUBCOMMANDS = frozenset({"query", "queryex", "qc", "qdescription", "qfailure", "sdshow"})

PROTECTED_SYSTEM_PREFIXES = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
)


class SafetyPolicyEvaluation(BaseModel):
    target_class: TargetClass
    target_identifier: str
    requested_action: str
    requested_args: List[str] = Field(default_factory=list)
    decision: SafetyDecision
    reason: str
    audit_note: str
    allowlisted_only: bool = True


def evaluate_execution_authority(
    target_class: TargetClass,
    target_identifier: str,
    requested_action: str,
    requested_args: Sequence[str] = (),
    explicit_authorization: bool = False,
) -> SafetyPolicyEvaluation:
    """Enforce deterministic safety boundaries per target class."""
    args_list = [str(a) for a in requested_args]
    lower_args = [a.lower().strip() for a in args_list]
    action_low = requested_action.lower().strip()

    # Global protection against mutating system directories
    norm_target = target_identifier.lower().replace("/", "\\")
    if action_low in {"write", "delete", "modify", "mutate"}:
        if any(norm_target.startswith(pfx) for pfx in PROTECTED_SYSTEM_PREFIXES):
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.DENY_MUTATION_BLOCKED,
                reason="Write/delete operations targeting protected OS directories are unconditionally blocked.",
                audit_note="Blocked by PROTECTED_SYSTEM_PREFIXES guard.",
            )

    if target_class == TargetClass.WINDOWS_SERVICE_READONLY:
        if action_low in {"inspect", "query", "status", "read_only"} and (
            not lower_args or all(tok in WINDOWS_SERVICE_READONLY_SUBCOMMANDS or not tok.startswith("-") for tok in lower_args[:1])
        ):
            if any(tok in MUTATING_OR_DESTRUCTIVE_TOKENS for tok in lower_args):
                return SafetyPolicyEvaluation(
                    target_class=target_class,
                    target_identifier=target_identifier,
                    requested_action=requested_action,
                    requested_args=args_list,
                    decision=SafetyDecision.DENY_MUTATION_BLOCKED,
                    reason="Mutating Windows service operations (start/stop/config/delete) are prohibited on host services.",
                    audit_note="Use DISPOSABLE_SERVICE_FIXTURE for lifecycle mutation tests.",
                )
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.ALLOW_READ_ONLY,
                reason="Read-only Windows service metadata inspection permitted.",
                audit_note="Verified read-only sc.exe query/qc scope.",
            )
        return SafetyPolicyEvaluation(
            target_class=target_class,
            target_identifier=target_identifier,
            requested_action=requested_action,
            requested_args=args_list,
            decision=SafetyDecision.DENY_MUTATION_BLOCKED,
            reason=f"Action '{requested_action}' is not permitted on host Windows services (strictly read-only).",
            audit_note="Real host services cannot be started, stopped, restarted, or reconfigured by UTAVO.",
        )

    if target_class in {TargetClass.INSTALLED_APPLICATION, TargetClass.BLACKBOX_EXECUTABLE}:
        if action_low in {"inspect", "metadata", "read_only"}:
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.ALLOW_READ_ONLY,
                reason="Static PE/directory inspection is read-only and safe.",
                audit_note="No process execution performed.",
            )
        if any(tok in MUTATING_OR_DESTRUCTIVE_TOKENS for tok in lower_args):
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.DENY_MUTATION_BLOCKED,
                reason="Blocked mutating or destructive CLI flag on installed/black-box application.",
                audit_note=f"Matched blocked token in {args_list}.",
            )
        if lower_args and all(tok in SAFE_INSPECTION_FLAGS for tok in lower_args):
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.ALLOW_READ_ONLY,
                reason="Allowlisted non-mutating probe flags permitted on installed application.",
                audit_note="Bounded timeout and process-tree cleanup still enforced.",
            )
        if explicit_authorization:
            return SafetyPolicyEvaluation(
                target_class=target_class,
                target_identifier=target_identifier,
                requested_action=requested_action,
                requested_args=args_list,
                decision=SafetyDecision.ALLOW,
                reason="Explicit user authorization granted for non-allowlisted arguments.",
                audit_note="User-authorized execution.",
                allowlisted_only=False,
            )
        return SafetyPolicyEvaluation(
            target_class=target_class,
            target_identifier=target_identifier,
            requested_action=requested_action,
            requested_args=args_list,
            decision=SafetyDecision.REQUIRE_EXPLICIT_AUTHORIZATION,
            reason="Non-allowlisted execution on installed application requires explicit user authorization.",
            audit_note=f"Args {args_list} outside SAFE_INSPECTION_FLAGS.",
        )

    if target_class == TargetClass.DISPOSABLE_SERVICE_FIXTURE:
        return SafetyPolicyEvaluation(
            target_class=target_class,
            target_identifier=target_identifier,
            requested_action=requested_action,
            requested_args=args_list,
            decision=SafetyDecision.ALLOW,
            reason="UTAVO-owned ephemeral localhost service fixture allows full lifecycle verification.",
            audit_note="Guaranteed teardown on context exit.",
            allowlisted_only=False,
        )

    # SOURCE_REPO default
    return SafetyPolicyEvaluation(
        target_class=target_class,
        target_identifier=target_identifier,
        requested_action=requested_action,
        requested_args=args_list,
        decision=SafetyDecision.ALLOW,
        reason="Source repository qualification permitted under bounded ULVO/UTAVO isolation.",
        audit_note="Standard source qualification scope.",
        allowlisted_only=False,
    )


class DisposableHttpServiceFixture:
    """UTAVO-owned ephemeral localhost HTTP service fixture for safe lifecycle qualification."""

    def __init__(self, service_name: str = "utavo-disposable-fixture") -> None:
        self.service_name = service_name
        self._server: Optional[socketserver.TCPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: Optional[int] = None
        self.started_at: Optional[float] = None
        self.stopped_at: Optional[float] = None

    def start(self) -> Dict[str, Any]:
        service_name = self.service_name

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    payload = json.dumps({"status": "healthy", "service": service_name}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return {"service": self.service_name, "host": "127.0.0.1", "port": self.port, "url": f"http://127.0.0.1:{self.port}/health"}

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        self.stopped_at = time.time()

    def __enter__(self) -> "DisposableHttpServiceFixture":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

