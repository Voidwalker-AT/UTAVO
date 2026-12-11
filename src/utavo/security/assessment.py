"""Evidence-backed Security Assessments and read-only source security evaluators.

Migrates SecurityWorkbench's evidence-gated assessment model (EXTERNAL / INTERNAL / COMBINED)
and merges it with UTAVO's read-only 8-class static security analyzer with strict secret redaction.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pydantic import BaseModel, Field

from .parsers import NormalizedSecurityResult


class AssessmentMode(str, Enum):
    INTERNAL = "INTERNAL"
    EXTERNAL = "EXTERNAL"
    COMBINED = "COMBINED"


class AssessmentStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class SecuritySeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingClass(str, Enum):
    SECRET_EXPOSURE = "secret_exposure"
    UNSAFE_EXECUTION = "unsafe_execution"
    PATH_TRAVERSAL = "path_traversal"
    DEPENDENCY_LOCKFILE_RISK = "dependency_lockfile_risk"
    INSECURE_CONFIGURATION = "insecure_configuration"
    PERMISSION_BOUNDARY_VIOLATION = "permission_boundary_violation"
    AUTH_AND_SESSION_HYGIENE = "auth_and_session_hygiene"
    EXTERNAL_SCANNER_FINDING = "external_scanner_finding"


class SecurityFinding(BaseModel):
    finding_id: str
    finding_class: FindingClass
    severity: SecuritySeverity
    title: str
    location: str
    line_number: Optional[int] = None
    evidence_excerpt: str
    remediation: str
    redacted: bool = False


class SecurityAssessmentReport(BaseModel):
    target: str
    mode: AssessmentMode
    profile_id: str
    status: AssessmentStatus
    evidence_collected: bool
    files_scanned: int = 0
    findings: List[SecurityFinding] = Field(default_factory=list)
    severity_counts: Dict[str, int] = Field(default_factory=dict)
    class_counts: Dict[str, int] = Field(default_factory=dict)
    summary: str
    generated_at: str


_IGNORED_SCAN_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".worktrees",
    }
)

_SCAN_EXTS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".rs",
        ".go",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".env",
        ".ini",
        ".cfg",
        ".sh",
        ".ps1",
    }
)

_SECRET_PATTERNS: Sequence[tuple[str, re.Pattern[str], SecuritySeverity]] = (
    (
        "AWS Access Key ID",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        SecuritySeverity.CRITICAL,
    ),
    (
        "GitHub Personal Access Token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
        SecuritySeverity.CRITICAL,
    ),
    (
        "Private Key Material",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
        SecuritySeverity.CRITICAL,
    ),
    (
        "Hardcoded API Secret/Token",
        re.compile(
            r"""(?i)\b(?:api_key|api_secret|secret_key|access_token|auth_token|private_token)\s*[:=]\s*['"]([A-Za-z0-9_\-\/+=]{16,})['"]"""
        ),
        SecuritySeverity.HIGH,
    ),
)

_UNSAFE_EXEC_PATTERNS: Sequence[tuple[str, re.Pattern[str], SecuritySeverity, str]] = (
    (
        "Subprocess with shell=True",
        re.compile(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True"),
        SecuritySeverity.HIGH,
        "Avoid shell=True; pass argument lists directly to bounded subprocess execution.",
    ),
    (
        "os.system shell execution",
        re.compile(r"\bos\.system\s*\("),
        SecuritySeverity.HIGH,
        "Replace os.system with argument-list subprocess calls without shell interpolation.",
    ),
    (
        "Dynamic eval/exec usage",
        re.compile(r"\b(?:eval|exec)\s*\("),
        SecuritySeverity.HIGH,
        "Avoid eval/exec on untrusted inputs; use ast.literal_eval or explicit parsers.",
    ),
    (
        "Unsafe pickle.loads deserialization",
        re.compile(r"\bpickle\.loads?\s*\("),
        SecuritySeverity.HIGH,
        "Avoid pickle deserialization of untrusted data; use JSON or schema-validated formats.",
    ),
    (
        "Unsafe yaml.load without SafeLoader",
        re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        SecuritySeverity.MEDIUM,
        "Use yaml.safe_load() instead of yaml.load().",
    ),
)

_CONFIG_PATTERNS: Sequence[tuple[str, re.Pattern[str], SecuritySeverity, str]] = (
    (
        "TLS certificate verification disabled",
        re.compile(r"\bverify\s*=\s*False\b"),
        SecuritySeverity.HIGH,
        "Enable TLS certificate verification (verify=True).",
    ),
    (
        "Wildcard CORS allow_origins",
        re.compile(r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]"""),
        SecuritySeverity.MEDIUM,
        "Restrict CORS allow_origins to explicit trusted origins.",
    ),
    (
        "Unrestricted 0.0.0.0 network bind",
        re.compile(r"""['"]0\.0\.0\.0['"]"""),
        SecuritySeverity.LOW,
        "Bind local tools and dev servers to 127.0.0.1 unless public exposure is intended.",
    ),
)

_PATH_TRAVERSAL_RE = re.compile(r"""(?:\.\./|\.\.\\)""")
_PERM_777_RE = re.compile(r"\b0o?777\b")
_HARDCODED_PASSWORD_RE = re.compile(
    r"""(?i)\b(?:password|passwd|db_password|admin_password)\s*[:=]\s*['"]([^'"]{6,})['"]"""
)
_HTTP_DEP_RE = re.compile(r"""http://(?!127\.0\.0\.1|localhost)[^\s'"]+""", re.IGNORECASE)


def redact_secret_value(raw_value: str) -> str:
    """Redact a detected secret so raw credentials never appear in reports or logs."""
    val = (raw_value or "").strip()
    if len(val) <= 6:
        return "[REDACTED]"
    return f"{val[:3]}***[REDACTED:{len(val)}chars]"


def _redact_line(line: str, secret: str) -> str:
    return line.replace(secret, redact_secret_value(secret)).strip()[:180]


def assess_repository_security(
    repo_root: Path,
    *,
    max_files: int = 500,
    max_file_bytes: int = 65_536,
) -> SecurityAssessmentReport:
    """Perform a strictly read-only 8-class static security assessment on a repository."""
    now = datetime.now(timezone.utc).isoformat()
    root = Path(repo_root)
    if not root.exists() or not root.is_dir():
        return SecurityAssessmentReport(
            target=str(repo_root),
            mode=AssessmentMode.INTERNAL,
            profile_id="internal-repository",
            status=AssessmentStatus.INCONCLUSIVE,
            evidence_collected=False,
            files_scanned=0,
            findings=[],
            summary=f"Repository root does not exist or is not a directory: {repo_root}",
            generated_at=now,
        )

    findings: List[SecurityFinding] = []
    files_scanned = 0
    has_pyproject_or_pkg = False
    has_lockfile = False
    lockfile_names = {"uv.lock", "poetry.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock"}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_SCAN_DIRS)
        for fname in sorted(filenames):
            if fname in lockfile_names:
                has_lockfile = True
            if fname in {"pyproject.toml", "package.json", "requirements.txt", "Cargo.toml"}:
                has_pyproject_or_pkg = True
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            if fpath.suffix.lower() not in _SCAN_EXTS and fname not in {"requirements.txt", ".env"}:
                continue
            if files_scanned >= max_files:
                break
            try:
                raw = fpath.read_bytes()[:max_file_bytes]
                text = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            is_test = "/tests/" in f"/{rel}" or fname.startswith("test_") or fname.endswith("_test.py")

            for idx, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                    continue

                # 1. Secret exposure (always redact!)
                for label, pat, sev in _SECRET_PATTERNS:
                    m = pat.search(line)
                    if m:
                        secret_val = m.group(1)
                        if "REDACTED" in secret_val or "EXAMPLE" in secret_val.upper():
                            continue
                        findings.append(
                            SecurityFinding(
                                finding_id=f"SEC-{len(findings)+1:04d}",
                                finding_class=FindingClass.SECRET_EXPOSURE,
                                severity=sev,
                                title=f"Potential {label} detected",
                                location=rel,
                                line_number=idx,
                                evidence_excerpt=_redact_line(line, secret_val),
                                remediation="Remove hardcoded secret from source and inject via secure secret store or environment.",
                                redacted=True,
                            )
                        )

                # 2. Auth/password hygiene (with redaction)
                pm = _HARDCODED_PASSWORD_RE.search(line)
                if pm and not is_test:
                    pw_val = pm.group(1)
                    if "REDACTED" not in pw_val and not pw_val.startswith("$"):
                        findings.append(
                            SecurityFinding(
                                finding_id=f"SEC-{len(findings)+1:04d}",
                                finding_class=FindingClass.AUTH_AND_SESSION_HYGIENE,
                                severity=SecuritySeverity.HIGH,
                                title="Hardcoded password literal detected",
                                location=rel,
                                line_number=idx,
                                evidence_excerpt=_redact_line(line, pw_val),
                                remediation="Do not hardcode passwords in source code; load credentials securely at runtime.",
                                redacted=True,
                            )
                        )

                if is_test:
                    continue

                # 3. Unsafe execution
                for label, pat, sev, rem in _UNSAFE_EXEC_PATTERNS:
                    if pat.search(line):
                        findings.append(
                            SecurityFinding(
                                finding_id=f"SEC-{len(findings)+1:04d}",
                                finding_class=FindingClass.UNSAFE_EXECUTION,
                                severity=sev,
                                title=label,
                                location=rel,
                                line_number=idx,
                                evidence_excerpt=stripped[:180],
                                remediation=rem,
                            )
                        )

                # 4. Insecure configuration
                for label, pat, sev, rem in _CONFIG_PATTERNS:
                    if pat.search(line):
                        findings.append(
                            SecurityFinding(
                                finding_id=f"SEC-{len(findings)+1:04d}",
                                finding_class=FindingClass.INSECURE_CONFIGURATION,
                                severity=sev,
                                title=label,
                                location=rel,
                                line_number=idx,
                                evidence_excerpt=stripped[:180],
                                remediation=rem,
                            )
                        )

                # 5. Permission boundary violation (0o777)
                if _PERM_777_RE.search(line):
                    findings.append(
                        SecurityFinding(
                            finding_id=f"SEC-{len(findings)+1:04d}",
                            finding_class=FindingClass.PERMISSION_BOUNDARY_VIOLATION,
                            severity=SecuritySeverity.MEDIUM,
                            title="World-writable 0o777 file permission mode",
                            location=rel,
                            line_number=idx,
                            evidence_excerpt=stripped[:180],
                            remediation="Use least-privilege file modes (e.g., 0o600 or 0o755).",
                        )
                    )

                # 6. Path traversal literals in non-comment code joining paths
                if ("open(" in line or "Path(" in line or "os.path.join(" in line) and _PATH_TRAVERSAL_RE.search(line):
                    findings.append(
                        SecurityFinding(
                            finding_id=f"SEC-{len(findings)+1:04d}",
                            finding_class=FindingClass.PATH_TRAVERSAL,
                            severity=SecuritySeverity.MEDIUM,
                            title="Relative parent-directory traversal in file operation",
                            location=rel,
                            line_number=idx,
                            evidence_excerpt=stripped[:180],
                            remediation="Canonicalize paths with Path.resolve() and verify is_relative_to(allowed_root).",
                        )
                    )

                # 7. Dependency/lockfile risk (plain HTTP URLs in manifests)
                if fname in {"requirements.txt", "pyproject.toml", "package.json"} and _HTTP_DEP_RE.search(line):
                    findings.append(
                        SecurityFinding(
                            finding_id=f"SEC-{len(findings)+1:04d}",
                            finding_class=FindingClass.DEPENDENCY_LOCKFILE_RISK,
                            severity=SecuritySeverity.MEDIUM,
                            title="Unencrypted http:// dependency source in manifest",
                            location=rel,
                            line_number=idx,
                            evidence_excerpt=stripped[:180],
                            remediation="Use HTTPS URLs with pinned integrity hashes for package dependencies.",
                        )
                    )

    if has_pyproject_or_pkg and not has_lockfile:
        findings.append(
            SecurityFinding(
                finding_id=f"SEC-{len(findings)+1:04d}",
                finding_class=FindingClass.DEPENDENCY_LOCKFILE_RISK,
                severity=SecuritySeverity.LOW,
                title="Dependency manifest found without lockfile",
                location=str(root.name),
                line_number=None,
                evidence_excerpt="No uv.lock / poetry.lock / package-lock.json / Cargo.lock detected.",
                remediation="Commit a reproducible lockfile to pin transitive dependency versions.",
            )
        )

    return _finalize_assessment(
        target=str(root.resolve()),
        mode=AssessmentMode.INTERNAL,
        profile_id="internal-repository",
        evidence_collected=files_scanned > 0,
        files_scanned=files_scanned,
        findings=findings,
        generated_at=now,
    )


def run_security_assessment(
    target: str,
    mode: AssessmentMode = AssessmentMode.INTERNAL,
    *,
    profile_id: str = "internal-repository",
    external_results: Sequence[NormalizedSecurityResult] = (),
) -> SecurityAssessmentReport:
    """Run an evidence-backed security assessment (INTERNAL, EXTERNAL, or COMBINED).

    Enforces SecurityWorkbench's non-negotiable invariant:
    no PASS/FAIL conclusion may be issued without collected evidence.
    """
    now = datetime.now(timezone.utc).isoformat()
    findings: List[SecurityFinding] = []
    files_scanned = 0
    evidence_collected = False

    if mode in {AssessmentMode.INTERNAL, AssessmentMode.COMBINED}:
        internal = assess_repository_security(Path(target))
        files_scanned = internal.files_scanned
        findings.extend(internal.findings)
        evidence_collected = evidence_collected or internal.evidence_collected

    if mode in {AssessmentMode.EXTERNAL, AssessmentMode.COMBINED}:
        if external_results:
            evidence_collected = True
            for res in external_results:
                for pf in res.findings:
                    sev = SecuritySeverity(pf.severity) if pf.severity in {s.value for s in SecuritySeverity} else SecuritySeverity.INFO
                    findings.append(
                        SecurityFinding(
                            finding_id=f"SEC-{len(findings)+1:04d}",
                            finding_class=FindingClass.EXTERNAL_SCANNER_FINDING,
                            severity=sev,
                            title=f"[{res.tool}] {pf.title}",
                            location=pf.location or res.target,
                            line_number=None,
                            evidence_excerpt=pf.evidence[:180],
                            remediation="Review normalized scanner finding against target scope and remediate confirmed exposures.",
                        )
                    )

    return _finalize_assessment(
        target=target,
        mode=mode,
        profile_id=profile_id,
        evidence_collected=evidence_collected,
        files_scanned=files_scanned,
        findings=findings,
        generated_at=now,
    )


def _finalize_assessment(
    *,
    target: str,
    mode: AssessmentMode,
    profile_id: str,
    evidence_collected: bool,
    files_scanned: int,
    findings: List[SecurityFinding],
    generated_at: str,
) -> SecurityAssessmentReport:
    sev_counts: Dict[str, int] = {}
    cls_counts: Dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        cls_counts[f.finding_class.value] = cls_counts.get(f.finding_class.value, 0) + 1

    if not evidence_collected:
        status = AssessmentStatus.INCONCLUSIVE
        summary = "Assessment INCONCLUSIVE: no verifiable internal or external evidence was collected."
    elif sev_counts.get("critical", 0) > 0 or sev_counts.get("high", 0) > 0:
        status = AssessmentStatus.FAIL
        summary = (
            f"Assessment FAIL: {sev_counts.get('critical', 0)} critical and "
            f"{sev_counts.get('high', 0)} high severity finding(s) across {files_scanned} scanned file(s)."
        )
    elif sev_counts.get("medium", 0) > 0:
        status = AssessmentStatus.WARN
        summary = f"Assessment WARN: {sev_counts.get('medium', 0)} medium severity finding(s) detected."
    else:
        status = AssessmentStatus.PASS
        summary = f"Assessment PASS: zero critical/high/medium findings across {files_scanned} scanned file(s)."

    return SecurityAssessmentReport(
        target=target,
        mode=mode,
        profile_id=profile_id,
        status=status,
        evidence_collected=evidence_collected,
        files_scanned=files_scanned,
        findings=findings,
        severity_counts=sev_counts,
        class_counts=cls_counts,
        summary=summary,
        generated_at=generated_at,
    )
