"""Scope-validated optional security scanner output parsers migrated from SecurityWorkbench."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field


class ParsedFinding(BaseModel):
    title: str
    severity: str = "info"
    finding_type: str = "generic"
    location: str = ""
    evidence: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)


class NormalizedSecurityResult(BaseModel):
    tool: str
    target: str
    summary: Dict[str, Any] = Field(default_factory=dict)
    findings: List[ParsedFinding] = Field(default_factory=list)
    data: Dict[str, Any] = Field(default_factory=dict)


_HOSTNAME_RE = re.compile(r"^[a-z0-9.-]+$", re.IGNORECASE)
_NMAP_PORT_RE = re.compile(
    r'<port\s+protocol="([^"]+)"\s+portid="(\d+)">([\s\S]*?)</port>',
    re.IGNORECASE,
)
_NMAP_STATE_RE = re.compile(r'<state\s+state="([^"]+)"', re.IGNORECASE)
_NMAP_SERVICE_RE = re.compile(
    r'<service\s+name="([^"]+)"(?:\s+product="([^"]*)")?(?:\s+version="([^"]*)")?',
    re.IGNORECASE,
)


def _extract_hostname(value: str) -> Optional[str]:
    norm = (value or "").strip().lower().rstrip(".")
    if not norm:
        return None
    if "://" in norm:
        parsed = urlparse(norm)
        host = (parsed.hostname or "").lower().rstrip(".")
        return host or None
    if ":" in norm and not norm.startswith("["):
        norm = norm.split(":", 1)[0]
    if _HOSTNAME_RE.match(norm):
        return norm
    return None


def is_in_domain_scope(candidate: str, scope: str) -> bool:
    cand_host = _extract_hostname(candidate)
    scope_host = _extract_hostname(scope)
    if not cand_host or not scope_host:
        return False
    return cand_host == scope_host or cand_host.endswith(f".{scope_host}")


def is_same_host(candidate: str, scope: str) -> bool:
    cand_host = _extract_hostname(candidate)
    scope_host = _extract_hostname(scope)
    return bool(cand_host and scope_host and cand_host == scope_host)


def parse_subfinder(stdout: str, target: str) -> NormalizedSecurityResult:
    candidates = [line.strip().lower() for line in stdout.splitlines() if line.strip()]
    in_scope = [host for host in candidates if is_in_domain_scope(host, target)]
    hosts = sorted(set(in_scope))
    return NormalizedSecurityResult(
        tool="subfinder",
        target=target,
        summary={
            "discovered": len(hosts),
            "duplicates_removed": len(in_scope) - len(hosts),
            "rejected_out_of_scope": len(candidates) - len(in_scope),
        },
        findings=[],
        data={"hosts": hosts},
    )


def parse_httpx(stdout: str, target: str) -> NormalizedSecurityResult:
    services: List[Dict[str, Any]] = []
    malformed = 0
    rejected = 0
    for line in stdout.splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            malformed += 1
            continue
        parsed = urlparse(item["url"])
        if parsed.scheme not in {"http", "https"}:
            malformed += 1
            continue
        if not is_same_host(item["url"], target):
            rejected += 1
            continue
        services.append(item)
    return NormalizedSecurityResult(
        tool="httpx",
        target=target,
        summary={
            "responsive": len(services),
            "malformed_records": malformed,
            "rejected_out_of_scope": rejected,
        },
        findings=[],
        data={"services": services},
    )


def parse_nuclei(stdout: str, target: str) -> NormalizedSecurityResult:
    findings: List[ParsedFinding] = []
    records: List[Dict[str, Any]] = []
    malformed = 0
    rejected = 0
    valid_sev = {"info", "low", "medium", "high", "critical"}
    for line in stdout.splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(item, dict):
            malformed += 1
            continue
        location = str(item.get("matched-at") or item.get("host") or target)
        if not is_same_host(location, target):
            rejected += 1
            continue
        records.append(item)
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        raw_sev = str(info.get("severity") or "info").lower()
        sev = raw_sev if raw_sev in valid_sev else "info"
        findings.append(
            ParsedFinding(
                title=str(info.get("name") or item.get("template-id") or "Nuclei finding"),
                severity=sev,
                finding_type=str(item.get("template-id") or "template-match"),
                location=location,
                evidence=str(item.get("matcher_name") or item.get("extracted_results") or "Template matched"),
                metadata=item,
            )
        )
    sev_counts: Dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    return NormalizedSecurityResult(
        tool="nuclei",
        target=target,
        summary={
            "findings": len(findings),
            "severity": sev_counts,
            "malformed_records": malformed,
            "rejected_out_of_scope": rejected,
        },
        findings=findings,
        data={"records": records},
    )


def parse_nmap_xml(xml_text: str, target: str) -> NormalizedSecurityResult:
    ports: List[Dict[str, Any]] = []
    for m in _NMAP_PORT_RE.finditer(xml_text):
        proto, port_str, body = m.group(1), m.group(2), m.group(3)
        st_m = _NMAP_STATE_RE.search(body)
        state = st_m.group(1) if st_m else "unknown"
        svc_m = _NMAP_SERVICE_RE.search(body)
        ports.append(
            {
                "protocol": proto,
                "port": int(port_str),
                "state": state,
                "service": svc_m.group(1) if svc_m else None,
                "product": svc_m.group(2) if svc_m else None,
                "version": svc_m.group(3) if svc_m else None,
            }
        )
    open_ports = [p for p in ports if p["state"] == "open"]
    findings = [
        ParsedFinding(
            title=f"Open port {p['port']}/{p['protocol']}",
            severity="info",
            finding_type="open-port",
            location=target,
            evidence=json.dumps(p, sort_keys=True),
            metadata=p,
        )
        for p in open_ports
    ]
    return NormalizedSecurityResult(
        tool="nmap",
        target=target,
        summary={"ports": len(ports), "open_ports": len(open_ports)},
        findings=findings,
        data={"host": target, "ports": ports},
    )
