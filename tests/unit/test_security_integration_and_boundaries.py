"""Migrated SecurityWorkbench capabilities + adversarial execution-boundary safety tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.execution.process_control import run_bounded_command, validate_command_arguments, validate_execution_scope
from utavo.execution.safety_authority import SafetyDecision, TargetClass, evaluate_execution_authority
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.models.policy import ExecutionPolicy
from utavo.persistence.database import Database
from utavo.security import (
    AssessmentMode,
    AssessmentStatus,
    FindingClass,
    ResilienceMode,
    assess_repository_security,
    evaluate_profile_readiness,
    list_security_profiles,
    parse_httpx,
    parse_nmap_xml,
    parse_nuclei,
    parse_subfinder,
    redact_secret_value,
    run_loopback_resilience_lab,
    run_security_assessment,
    validate_loopback_target,
)


def test_security_profiles_and_approval_expiry_gates() -> None:
    profiles = list_security_profiles()
    ids = {p.id for p in profiles}
    assert ids == {"safe-external", "authorized-active", "internal-repository", "approved-resilience"}

    # Active profile without approval -> blocked
    r_unappr = evaluate_profile_readiness("authorized-active", "https://example.org", approved=False)
    assert not r_unappr.ready
    assert r_unappr.decision == "BLOCKED_APPROVAL_REQUIRED"

    # Active profile with expired approval -> blocked
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    r_expired = evaluate_profile_readiness(
        "authorized-active", "https://example.org", approved=True, approval_expires_at=past
    )
    assert not r_expired.ready
    assert r_expired.decision == "BLOCKED_APPROVAL_EXPIRED"

    # Active profile with future approval + matching scope -> ready
    future = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    r_ok = evaluate_profile_readiness(
        "authorized-active",
        "https://api.example.org",
        approved=True,
        approval_expires_at=future,
        allowed_scope="example.org",
    )
    assert r_ok.ready
    assert r_ok.decision == "READY"

    # Scope violation -> blocked
    r_scope = evaluate_profile_readiness(
        "authorized-active",
        "https://evil.org",
        approved=True,
        approval_expires_at=future,
        allowed_scope="example.org",
    )
    assert not r_scope.ready
    assert r_scope.decision == "BLOCKED_SCOPE"

    # Resilience profile rejects non-loopback unconditionally
    r_nonloop = evaluate_profile_readiness("approved-resilience", "http://192.168.1.10:8080", approved=True)
    assert not r_nonloop.ready
    assert r_nonloop.decision == "BLOCKED_SCOPE"


def test_security_assessment_detects_findings_and_redacts_secrets(tmp_path: Path) -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4"
    sample = tmp_path / "app.py"
    sample.write_text(
        "\n".join(
            [
                f'AWS_KEY = "{fake_aws}"',
                f'GH_TOKEN = "{fake_gh}"',
                'admin_password = "SuperSecretPassword123"',
                "import subprocess, os",
                'subprocess.run("echo hi", shell=True)',
                "os.chmod('x', 0o777)",
                "open('../escape.txt')",
                'allow_origins = ["*"]',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("http://insecure.example.com/pkg.whl\n", encoding="utf-8")

    report = assess_repository_security(tmp_path)
    assert report.evidence_collected is True
    assert report.status == AssessmentStatus.FAIL
    classes = {f.finding_class for f in report.findings}
    assert FindingClass.SECRET_EXPOSURE in classes
    assert FindingClass.UNSAFE_EXECUTION in classes
    assert FindingClass.PATH_TRAVERSAL in classes
    assert FindingClass.DEPENDENCY_LOCKFILE_RISK in classes
    assert FindingClass.INSECURE_CONFIGURATION in classes
    assert FindingClass.PERMISSION_BOUNDARY_VIOLATION in classes
    assert FindingClass.AUTH_AND_SESSION_HYGIENE in classes

    # Critical invariant: raw secret values MUST NEVER appear in serialized report
    dumped = json.dumps(report.model_dump(mode="json"))
    assert fake_aws not in dumped
    assert fake_gh not in dumped
    assert "SuperSecretPassword123" not in dumped
    assert "[REDACTED" in dumped
    assert redact_secret_value(fake_aws).startswith("AKI***[REDACTED:")


def test_security_assessment_requires_evidence_for_pass_or_fail() -> None:
    # External assessment with zero external results must be INCONCLUSIVE, never PASS
    rep = run_security_assessment("example.org", mode=AssessmentMode.EXTERNAL, profile_id="safe-external")
    assert rep.evidence_collected is False
    assert rep.status == AssessmentStatus.INCONCLUSIVE


def test_security_parsers_enforce_scope_filtering() -> None:
    sub = parse_subfinder("a.example.org\nb.example.org\na.example.org\nevil.com\n", "example.org")
    assert sub.summary["discovered"] == 2
    assert sub.summary["rejected_out_of_scope"] == 1

    hx = parse_httpx(
        '{"url":"https://api.example.org","status_code":200}\n{"url":"https://evil.com"}\nnot-json\n',
        "api.example.org",
    )
    assert hx.summary["responsive"] == 1
    assert hx.summary["rejected_out_of_scope"] == 1
    assert hx.summary["malformed_records"] == 1

    nuc = parse_nuclei(
        '{"template-id":"cve-test","matched-at":"https://api.example.org/x","info":{"name":"Test","severity":"high"}}\n'
        '{"template-id":"oob","matched-at":"https://other.org/y","info":{"name":"OOB","severity":"critical"}}\n',
        "api.example.org",
    )
    assert nuc.summary["findings"] == 1
    assert nuc.summary["rejected_out_of_scope"] == 1

    nmap = parse_nmap_xml(
        '<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>',
        "127.0.0.1",
    )
    assert nmap.summary["ports"] == 2
    assert nmap.summary["open_ports"] == 1


def test_loopback_resilience_lab_blocks_non_loopback_and_runs_ephemeral() -> None:
    # Non-loopback rejected BEFORE any socket
    for bad in ["http://example.com:80", "http://192.168.1.5:8080", "http://localhost:8080", "ftp://127.0.0.1:21"]:
        with pytest.raises(ValueError):
            validate_loopback_target(bad)

    # Unapproved run rejected
    with pytest.raises(PermissionError):
        run_loopback_resilience_lab(mode=ResilienceMode.BASELINE, approved=False)

    # Approved ephemeral DEFENSE_COMPARISON runs on 127.0.0.1 and cleanly tears down
    rep = run_loopback_resilience_lab(
        mode=ResilienceMode.DEFENSE_COMPARISON,
        request_count=9,
        concurrency=3,
        approved=True,
    )
    assert rep.loopback_verified is True
    assert rep.errors == 0
    assert rep.defense_comparison is not None
    assert rep.defense_comparison["throttled_429_count"] > 0


def test_execution_boundary_never_spawns_subprocess_on_denied_operations(tmp_path: Path) -> None:
    """Adversarial Phase 4 test: verify subprocess.Popen is NEVER called when safety/scope/arg gates reject."""
    outside = tmp_path / "outside"
    inside = tmp_path / "inside"
    outside.mkdir()
    inside.mkdir()

    with patch("utavo.execution.process_control.subprocess.Popen") as mock_popen:
        # 1. Mutating host Windows service -> DENY_MUTATION_BLOCKED -> zero Popen
        with pytest.raises(PermissionError, match="DENY_MUTATION_BLOCKED"):
            run_bounded_command(
                ["sc.exe", "stop", "Spooler"],
                cwd=inside,
                policy=ExecutionPolicy(allowed_working_dir=str(inside)),
                target_class=TargetClass.WINDOWS_SERVICE_READONLY,
                target_identifier="Spooler",
                requested_action="stop",
            )

        # 2. Installed app with non-allowlisted arg without authorization -> REQUIRE_EXPLICIT_AUTHORIZATION -> zero Popen
        with pytest.raises(PermissionError, match="REQUIRE_EXPLICIT_AUTHORIZATION"):
            run_bounded_command(
                ["app.exe", "--custom-write"],
                cwd=inside,
                policy=ExecutionPolicy(allowed_working_dir=str(inside)),
                target_class=TargetClass.INSTALLED_APPLICATION,
                target_identifier=str(inside / "app.exe"),
                requested_action="execute",
                explicit_authorization=False,
            )

        # 3. Path traversal escaping allowed_working_dir -> ValueError -> zero Popen
        with pytest.raises(ValueError, match="scope violation"):
            run_bounded_command(
                ["python", "--version"],
                cwd=inside / ".." / "outside",
                policy=ExecutionPolicy(allowed_working_dir=str(inside)),
            )

        # 4. Argument injection / NUL byte / shell metacharacter in executable -> ValueError -> zero Popen
        with pytest.raises(ValueError, match="NUL byte"):
            run_bounded_command(["python", "--version\x00evil"], cwd=inside)
        with pytest.raises(ValueError, match="metacharacter"):
            run_bounded_command(["python;whoami", "--version"], cwd=inside)

        # 5. Pre-evaluated denied SafetyPolicyEvaluation -> PermissionError -> zero Popen
        denied = evaluate_execution_authority(
            TargetClass.BLACKBOX_EXECUTABLE,
            r"C:\Windows\System32\cmd.exe",
            "write",
            ["--delete"],
        )
        assert denied.decision == SafetyDecision.DENY_MUTATION_BLOCKED
        with pytest.raises(PermissionError):
            run_bounded_command(["cmd.exe", "--delete"], cwd=inside, safety_evaluation=denied)

        # Confirm Popen was NEVER invoked across all adversarial attempts
        mock_popen.assert_not_called()


def test_mcp_security_tools_respect_read_only_vs_execution_boundary(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    srv_ro = UtavoMcpServer(gateway=AgentGateway(db), allow_execution=False)

    # Read-only profiles list works
    r1 = srv_ro.handle_message(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_security_profiles", "arguments": {}}})
    )
    assert r1 is not None and not r1["result"]["isError"]
    sc = r1["result"]["structuredContent"]
    profiles_list = sc.get("result", {}).get("profiles", [])
    assert len(profiles_list) == 4

    # Resilience lab blocked when server allow_execution=False even if approved=True
    r2 = srv_ro.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "run_loopback_resilience_lab", "arguments": {"approved": True}},
            }
        )
    )
    assert r2 is not None and r2["result"]["isError"] is True
