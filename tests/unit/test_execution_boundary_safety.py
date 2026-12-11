"""Section 6 execution-boundary safety audit tests with controlled fixtures."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import Database
from utavo.security.assessment import AssessmentMode, AssessmentStatus, run_security_assessment
from utavo.security.profiles import SECURITY_PROFILES, evaluate_profile_readiness
from utavo.security.resilience_lab import ResilienceMode, run_loopback_resilience_lab


def test_denied_operations_never_spawn_subprocess_or_network(tmp_path: Path) -> None:
    proj = tmp_path / "safe_proj"
    proj.mkdir()
    (proj / "app.py").write_text("print('hi')\n", encoding="utf-8")

    db = Database(tmp_path / "safety.db")
    gw = AgentGateway(db)
    ro_mcp = UtavoMcpServer(gateway=gw, allow_execution=False)

    reg = gw.register_project(str(proj), name="safe_proj")
    assert reg.ok
    pid = reg.result["id"]

    with patch.object(subprocess, "Popen", side_effect=AssertionError("Popen must not be called")), \
         patch.object(subprocess, "run", side_effect=AssertionError("run must not be called")):
        # 1. Read-only MCP blocks active plan execution
        r1 = ro_mcp.call_tool("execute_approved_plan", {"project_id": pid, "approved": True})
        assert not r1.get("ok", False)

        # 2. Read-only MCP blocks loopback resilience lab
        r2 = ro_mcp.call_tool(
            "run_loopback_resilience_lab",
            {"mode": "baseline", "approved": True},
        )
        assert not r2.get("ok", False)

        # 3. Unapproved resilience lab raises PermissionError without spawning
        with pytest.raises(PermissionError):
            run_loopback_resilience_lab(mode=ResilienceMode.BASELINE, approved=False)

        # 4. Non-loopback external target rejected before opening any socket
        with pytest.raises(ValueError):
            run_loopback_resilience_lab(
                mode=ResilienceMode.BASELINE,
                target_url="https://example.com/api",
                approved=True,
            )

        # 5. MCP active security profile requires explicit approval
        r5 = ro_mcp.call_tool(
            "run_security_assessment",
            {
                "target": str(proj),
                "mode": "internal",
                "profile_id": "authorized-active",
                "approved": False,
            },
        )
        assert not r5.get("ok", False)


def test_all_four_security_profiles_and_stale_approval_enforcement() -> None:
    assert set(SECURITY_PROFILES.keys()) == {
        "internal-repository",
        "safe-external",
        "authorized-active",
        "approved-resilience",
    }

    now = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    past = (now - timedelta(minutes=5)).isoformat()
    future = (now + timedelta(hours=1)).isoformat()

    # Unapproved active profile -> blocked
    r_unapproved = evaluate_profile_readiness(
        "authorized-active",
        "https://app.example.internal",
        approved=False,
        now_utc=now,
    )
    assert not r_unapproved.ready
    assert r_unapproved.decision == "BLOCKED_APPROVAL_REQUIRED"

    # Expired/stale approval -> blocked
    r_expired = evaluate_profile_readiness(
        "authorized-active",
        "https://app.example.internal",
        approved=True,
        approval_expires_at=past,
        now_utc=now,
    )
    assert not r_expired.ready
    assert r_expired.decision == "BLOCKED_APPROVAL_EXPIRED"

    # Scope escape -> blocked
    r_scope = evaluate_profile_readiness(
        "authorized-active",
        "https://evil.outside.test/admin",
        approved=True,
        approval_expires_at=future,
        allowed_scope="example.internal",
        now_utc=now,
    )
    assert not r_scope.ready
    assert r_scope.decision == "BLOCKED_SCOPE"

    # Non-loopback on approved-resilience -> blocked
    r_non_loopback = evaluate_profile_readiness(
        "approved-resilience",
        "http://192.168.1.50:8080/health",
        approved=True,
        approval_expires_at=future,
        now_utc=now,
    )
    assert not r_non_loopback.ready
    assert r_non_loopback.decision == "BLOCKED_SCOPE"

    # Valid approved active profile within scope -> ready
    r_ok = evaluate_profile_readiness(
        "authorized-active",
        "https://app.example.internal/health",
        approved=True,
        approval_expires_at=future,
        allowed_scope="example.internal",
        now_utc=now,
    )
    assert r_ok.ready
    assert r_ok.decision == "READY"


def test_secret_redaction_and_inconclusive_without_evidence(tmp_path: Path) -> None:
    proj = tmp_path / "secret_proj"
    proj.mkdir()
    raw_secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
    (proj / "config.py").write_text(f'TOKEN = "{raw_secret}"\n', encoding="utf-8")

    report = run_security_assessment(
        target=str(proj),
        mode=AssessmentMode.INTERNAL,
        profile_id="internal-repository",
    )
    assert report.evidence_collected is True
    assert report.status == AssessmentStatus.FAIL
    serialized = report.model_dump_json()
    assert raw_secret not in serialized, "Raw secret leaked into security assessment output!"

    # External mode with zero collected evidence must be INCONCLUSIVE, never PASS
    empty_ext = run_security_assessment(
        target="https://example.internal",
        mode=AssessmentMode.EXTERNAL,
        profile_id="safe-external",
        external_results=(),
    )
    assert empty_ext.evidence_collected is False
    assert empty_ext.status == AssessmentStatus.INCONCLUSIVE


def test_all_three_loopback_resilience_lab_modes_cleanly_execute() -> None:
    for mode in (ResilienceMode.BASELINE, ResilienceMode.BURST, ResilienceMode.DEFENSE_COMPARISON):
        rep = run_loopback_resilience_lab(
            mode=mode,
            request_count=9,
            concurrency=3,
            approved=True,
        )
        assert rep.loopback_verified is True
        assert rep.requests_sent >= 9
        if mode == ResilienceMode.DEFENSE_COMPARISON:
            assert rep.defense_comparison is not None
            assert rep.defense_comparison["throttled_429_count"] >= 1
