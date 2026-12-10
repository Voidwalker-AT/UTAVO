"""Read-only black-box inspection for executables, installed applications, and Windows services."""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from utavo.execution.safety_authority import (
    SafetyDecision,
    TargetClass,
    evaluate_execution_authority,
)


class PEBinaryMetadata(BaseModel):
    path: str
    size_bytes: int
    sha256: str
    is_pe: bool
    architecture: str = "unknown"
    subsystem: str = "unknown"  # console | windows_gui | other | unknown
    inferred_category: str = "software.unknown_binary"


class WindowsServiceMetadata(BaseModel):
    service_name: str
    exists: bool
    read_only_verified: bool = True
    state: str = "unknown"
    start_type: str = "unknown"
    binary_path_name: str = ""
    display_name: str = ""
    raw_query_excerpt: str = ""


class BlackBoxInspectionReport(BaseModel):
    target: str
    target_class: TargetClass
    read_only_verified: bool = True
    interface_category: str = "software.unknown"
    inferred_domain: str = "software"
    inferred_category: str = "software.unknown"
    confidence: str = "medium"
    pe_metadata: Optional[PEBinaryMetadata] = None
    installed_executables: List[PEBinaryMetadata] = Field(default_factory=list)
    service_metadata: Optional[WindowsServiceMetadata] = None
    safe_probe_output: Optional[str] = None
    safe_probe_exit_code: Optional[int] = None
    safe_help_excerpt: Optional[str] = None
    safety_decision: str = SafetyDecision.ALLOW_READ_ONLY.value
    evidence: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def inspect_pe_binary(exe_path: Path) -> PEBinaryMetadata:
    """Parse Windows PE headers strictly read-only without executing the binary."""
    raw = exe_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest().upper()
    size = len(raw)
    if size < 0x40 or raw[:2] != b"MZ":
        return PEBinaryMetadata(path=str(exe_path), size_bytes=size, sha256=sha, is_pe=False)

    pe_offset = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_offset + 24 > size or raw[pe_offset : pe_offset + 4] != b"PE" + bytes(2):
        return PEBinaryMetadata(path=str(exe_path), size_bytes=size, sha256=sha, is_pe=False)

    machine = struct.unpack_from("<H", raw, pe_offset + 4)[0]
    arch_map = {0x8664: "x64", 0x014C: "x86", 0xAA64: "ARM64"}
    arch = arch_map.get(machine, f"0x{machine:04x}")

    opt_offset = pe_offset + 24
    opt_magic = struct.unpack_from("<H", raw, opt_offset)[0] if opt_offset + 2 <= size else 0
    subsys_code = 0
    if opt_magic in (0x10B, 0x20B) and opt_offset + 70 <= size:
        subsys_code = struct.unpack_from("<H", raw, opt_offset + 68)[0]

    if subsys_code == 2:
        subsystem = "windows_gui"
        cat = "software.desktop_application"
    elif subsys_code == 3:
        subsystem = "console"
        cat = "software.cli_application"
    else:
        subsystem = f"other({subsys_code})"
        cat = "software.native_binary"

    return PEBinaryMetadata(
        path=str(exe_path),
        size_bytes=size,
        sha256=sha,
        is_pe=True,
        architecture=arch,
        subsystem=subsystem,
        inferred_category=cat,
    )


def inspect_windows_service_readonly(service_name: str) -> BlackBoxInspectionReport:
    """Strictly read-only Windows service inspection using sc.exe query & qc."""
    eval_res = evaluate_execution_authority(
        TargetClass.WINDOWS_SERVICE_READONLY,
        service_name,
        "inspect",
        ["query", service_name],
    )
    if eval_res.decision not in {SafetyDecision.ALLOW, SafetyDecision.ALLOW_READ_ONLY}:
        return BlackBoxInspectionReport(
            target=service_name,
            target_class=TargetClass.WINDOWS_SERVICE_READONLY,
            inferred_domain="systems",
            inferred_category="systems.background_service",
            safety_decision=eval_res.decision.value,
            warnings=[eval_res.reason],
        )

    q = subprocess.run(["sc.exe", "query", service_name], capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
    qc = subprocess.run(["sc.exe", "qc", service_name], capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
    exists = q.returncode == 0
    state = "unknown"
    start_type = "unknown"
    bin_path = ""
    disp_name = ""
    for line in (q.stdout or "").splitlines():
        s = line.strip()
        if s.startswith("STATE"):
            state = s.split(":", 1)[-1].strip()
    for line in (qc.stdout or "").splitlines():
        s = line.strip()
        if s.startswith("START_TYPE"):
            start_type = s.split(":", 1)[-1].strip()
        elif s.startswith("BINARY_PATH_NAME"):
            bin_path = s.split(":", 1)[-1].strip()
        elif s.startswith("DISPLAY_NAME"):
            disp_name = s.split(":", 1)[-1].strip()

    meta = WindowsServiceMetadata(
        service_name=service_name,
        exists=exists,
        read_only_verified=True,
        state=state,
        start_type=start_type,
        binary_path_name=bin_path,
        display_name=disp_name,
        raw_query_excerpt=(q.stdout or "")[:400],
    )
    return BlackBoxInspectionReport(
        target=service_name,
        target_class=TargetClass.WINDOWS_SERVICE_READONLY,
        read_only_verified=True,
        inferred_domain="systems",
        inferred_category="systems.background_service",
        confidence="high" if exists else "low",
        service_metadata=meta,
        safety_decision=eval_res.decision.value,
        evidence=[f"sc.exe query/qc verified service '{service_name}' (state={state}, start_type={start_type})"] if exists else [f"Service '{service_name}' not found"],
    )


def _infer_functional_domain_from_help(help_text: str, default_category: str) -> tuple[str, str, str, List[str]]:
    """Infer functional domain/category from approved read-only --help/--version output (no hardcoded binary names)."""
    low = (help_text or "").lower()
    if not low.strip():
        return "software", default_category, "medium", []

    orch_tokens = ("runtime", "vault", "toolchain", "environment", "orchestrat", "manifest", "session", "materialize", "isolate", "doctor")
    orch_hits = [t for t in orch_tokens if t in low]
    if len(orch_hits) >= 3:
        return (
            "systems",
            "systems.runtime_orchestrator",
            "high",
            [f"Read-only --help taxonomy matched runtime orchestrator signals: {', '.join(orch_hits[:6])}"],
        )

    qual_tokens = ("qualify", "verify", "suite", "catalog", "evidence", "retest", "benchmark")
    qual_hits = [t for t in qual_tokens if t in low]
    if len(qual_hits) >= 3:
        return (
            "software",
            "software.verification_platform",
            "high",
            [f"Read-only --help taxonomy matched verification platform signals: {', '.join(qual_hits[:6])}"],
        )

    net_tokens = ("serve", "listen", "port", "bind", "http", "proxy", "endpoint")
    net_hits = [t for t in net_tokens if t in low]
    if len(net_hits) >= 3:
        return (
            "networking",
            "networking.http_api",
            "medium",
            [f"Read-only --help taxonomy matched network service signals: {', '.join(net_hits[:6])}"],
        )

    return "software", default_category, "medium", []


def inspect_blackbox_executable(exe_path: Path, run_safe_version_probe: bool = False) -> BlackBoxInspectionReport:
    """Inspect a black-box executable with optional allowlisted --version/--help read-only probes."""
    if not exe_path.is_file():
        return BlackBoxInspectionReport(
            target=str(exe_path),
            target_class=TargetClass.BLACKBOX_EXECUTABLE,
            warnings=[f"Executable not found: {exe_path}"],
        )

    pe = inspect_pe_binary(exe_path)
    ev = [f"PE header parsed: arch={pe.architecture}, subsystem={pe.subsystem}, size={pe.size_bytes}"]
    probe_out = None
    probe_rc = None
    help_excerpt = None
    safety_dec = SafetyDecision.ALLOW_READ_ONLY.value
    inferred_domain = "software"
    inferred_category = pe.inferred_category
    confidence = "high" if pe.is_pe else "low"

    if run_safe_version_probe and pe.subsystem == "console":
        auth = evaluate_execution_authority(
            TargetClass.INSTALLED_APPLICATION,
            str(exe_path),
            "probe",
            ["--version"],
        )
        safety_dec = auth.decision.value
        if auth.decision in {SafetyDecision.ALLOW, SafetyDecision.ALLOW_READ_ONLY}:
            try:
                p = subprocess.run([str(exe_path), "--version"], capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
                probe_rc = p.returncode
                probe_out = (p.stdout or p.stderr or "").strip()[:300]
                ev.append(f"Allowlisted --version probe exited {probe_rc}: {probe_out[:120]}")
            except Exception as exc:
                ev.append(f"Allowlisted --version probe failed safely: {exc}")

        auth_help = evaluate_execution_authority(
            TargetClass.INSTALLED_APPLICATION,
            str(exe_path),
            "probe",
            ["--help"],
        )
        if auth_help.decision in {SafetyDecision.ALLOW, SafetyDecision.ALLOW_READ_ONLY}:
            try:
                ph = subprocess.run([str(exe_path), "--help"], capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
                raw_help = (ph.stdout or ph.stderr or "").strip()
                if raw_help:
                    help_excerpt = raw_help[:1200]
                    combined = f"{probe_out or ''}\n{raw_help}"
                    inferred_domain, inferred_category, confidence, help_ev = _infer_functional_domain_from_help(
                        combined, pe.inferred_category
                    )
                    ev.extend(help_ev)
            except Exception as exc:
                ev.append(f"Allowlisted --help probe failed safely: {exc}")

    return BlackBoxInspectionReport(
        target=str(exe_path),
        target_class=TargetClass.INSTALLED_APPLICATION if run_safe_version_probe else TargetClass.BLACKBOX_EXECUTABLE,
        read_only_verified=True,
        interface_category=pe.inferred_category,
        inferred_domain=inferred_domain,
        inferred_category=inferred_category,
        confidence=confidence,
        pe_metadata=pe,
        safe_probe_output=probe_out,
        safe_probe_exit_code=probe_rc,
        safe_help_excerpt=help_excerpt,
        safety_decision=safety_dec,
        evidence=ev,
    )

