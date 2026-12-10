"""Unit tests for universal black-box inspection, execution safety authority, and disposable fixtures."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from utavo.discovery.blackbox import inspect_blackbox_executable, inspect_windows_service_readonly
from utavo.execution.safety_authority import (
    DisposableHttpServiceFixture,
    SafetyDecision,
    TargetClass,
    evaluate_execution_authority,
)


def test_safety_blocks_host_windows_service_mutation() -> None:
    res = evaluate_execution_authority(
        TargetClass.WINDOWS_SERVICE_READONLY, "Spooler", "stop", ["stop", "Spooler"]
    )
    assert res.decision == SafetyDecision.DENY_MUTATION_BLOCKED


def test_safety_allows_host_windows_service_readonly_query() -> None:
    res = evaluate_execution_authority(
        TargetClass.WINDOWS_SERVICE_READONLY, "EventLog", "inspect", ["query", "EventLog"]
    )
    assert res.decision == SafetyDecision.ALLOW_READ_ONLY


def test_safety_blocks_destructive_installed_app_flags() -> None:
    res = evaluate_execution_authority(
        TargetClass.INSTALLED_APPLICATION, "git.exe", "probe", ["--uninstall"]
    )
    assert res.decision == SafetyDecision.DENY_MUTATION_BLOCKED


def test_safety_allows_allowlisted_installed_app_version_probe() -> None:
    res = evaluate_execution_authority(
        TargetClass.INSTALLED_APPLICATION, "git.exe", "probe", ["--version"]
    )
    assert res.decision == SafetyDecision.ALLOW_READ_ONLY


def test_safety_requires_authorization_for_non_allowlisted_installed_app_args() -> None:
    res = evaluate_execution_authority(
        TargetClass.INSTALLED_APPLICATION, "app.exe", "run", ["--custom-mode"]
    )
    assert res.decision == SafetyDecision.REQUIRE_EXPLICIT_AUTHORIZATION


def test_safety_blocks_protected_system_directory_write() -> None:
    res = evaluate_execution_authority(
        TargetClass.SOURCE_REPO, r"C:\Windows\System32\drivers", "delete", []
    )
    assert res.decision == SafetyDecision.DENY_MUTATION_BLOCKED


def test_disposable_http_service_fixture_lifecycle_and_teardown() -> None:
    with DisposableHttpServiceFixture("utavo-unit-fixture") as fx:
        assert fx.port is not None and fx.port > 0
        with urllib.request.urlopen(f"http://127.0.0.1:{fx.port}/health", timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "healthy"
            assert data["service"] == "utavo-unit-fixture"
    assert fx.stopped_at is not None


def test_blackbox_pe_inspection_on_python_executable() -> None:
    import sys

    report = inspect_blackbox_executable(Path(sys.executable), run_safe_version_probe=True)
    assert report.read_only_verified is True
    assert report.pe_metadata is not None
    assert report.pe_metadata.is_pe is True
    assert report.pe_metadata.subsystem == "console"
    assert report.safe_probe_exit_code == 0
    assert report.safe_probe_output is not None and "Python" in report.safe_probe_output


def test_readonly_windows_service_inspection_eventlog() -> None:
    report = inspect_windows_service_readonly("EventLog")
    assert report.read_only_verified is True
    assert report.service_metadata is not None
    assert report.service_metadata.exists is True
    assert report.inferred_category == "systems.background_service"
