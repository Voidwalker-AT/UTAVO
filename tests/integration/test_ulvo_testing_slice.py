"""Integration and unit tests for UTAVO centralized testing slice over ULVO."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from utavo.execution.ulvo_pytest_adapter import (
    parse_junit_xml_with_status,
    parse_ulvo_mixed_stdout,
)
from utavo.models.testing import RunStatus, TestItemStatus
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.testing_service import TestingService

FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "ulvo_pytest_fixture"


class TestUlvoStdoutSeparation:
    """Verify ULVO mixed stdout (child output + JSON envelope) is safely separated."""

    def test_parse_ulvo_mixed_stdout_separates_runner_output_and_envelope(self) -> None:
        mixed = (
            "============================= test session starts =============================\r\n"
            "collected 2 items\r\n"
            "2 passed in 0.03s\r\n"
            '{\n  "schema_version": 1,\n  "exit_code": 0,\n  "duration_ms": 184,\n'
            '  "cleanup_verdict": "RETAINED_BY_FLAG",\n  "active_lease_state": "READY"\n}\n'
        )
        runner_out, envelope = parse_ulvo_mixed_stdout(mixed)
        assert "2 passed in 0.03s" in runner_out
        assert "schema_version" not in runner_out
        assert envelope is not None
        assert envelope["schema_version"] == 1
        assert envelope["exit_code"] == 0

    def test_parse_ulvo_mixed_stdout_rejects_partial_child_spoofed_json(self) -> None:
        spoofed = 'child test stdout\n{"schema_version": 1, "exit_code": 0}\n'
        runner_out, envelope = parse_ulvo_mixed_stdout(spoofed)
        assert envelope is None
        assert runner_out == spoofed

    def test_parse_ulvo_mixed_stdout_handles_plain_runner_output(self) -> None:
        plain = "pytest output without trailing ulvo json\n"
        runner_out, envelope = parse_ulvo_mixed_stdout(plain)
        assert runner_out == plain
        assert envelope is None

    def test_parse_junit_xml_distinguishes_missing_malformed_empty_ok(self, tmp_path: Path) -> None:
        missing_items, missing_state = parse_junit_xml_with_status(tmp_path / "absent.xml")
        assert missing_items == []
        assert missing_state == "missing"

        bad_xml = tmp_path / "malformed.xml"
        bad_xml.write_text("<testsuite><testcase", encoding="utf-8")
        bad_items, bad_state = parse_junit_xml_with_status(bad_xml)
        assert bad_items == []
        assert bad_state == "malformed"

        empty_xml = tmp_path / "empty.xml"
        empty_xml.write_text("<testsuites></testsuites>", encoding="utf-8")
        empty_items, empty_state = parse_junit_xml_with_status(empty_xml)
        assert empty_items == []
        assert empty_state == "empty"


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not installed")
class TestCentralizedUlvoTestingSlice:
    """End-to-end verification of pass, assertion failure, no-tests, blocked, and run comparison."""

    def test_pass_fail_no_tests_and_comparison_via_ulvo(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "utavo_slice.db")
        project_service = ProjectService(db)
        testing_service = TestingService(db, project_service)

        project = project_service.register(FIXTURE_ROOT, name="ULVO Pytest Fixture")
        defn = testing_service.create_definition(
            name="pytest-unit",
            adapter="pytest",
            target_pattern="tests",
            description="Reusable pytest unit test definition",
        )

        suite_pass = testing_service.register_suite(
            project.id, defn.id, name="pass-suite", target_path="tests/test_pass.py", approved=True
        )
        suite_fail = testing_service.register_suite(
            project.id, defn.id, name="fail-suite", target_path="tests/test_fail.py", approved=True
        )
        suite_empty = testing_service.register_suite(
            project.id, defn.id, name="empty-suite", target_path="tests/test_empty.py", approved=True
        )

        # 1. Passing fixture -> ONLY this is green
        run_pass = testing_service.execute_suite(suite_pass.id)
        assert run_pass.status == RunStatus.PASSED
        assert run_pass.is_green is True
        assert run_pass.exit_code == 0
        assert run_pass.total == 2
        assert run_pass.passed == 2
        assert run_pass.failed == 0
        assert run_pass.runtime_identity.ulvo_version is not None
        assert run_pass.runtime_identity.environment_id is not None
        assert run_pass.runtime_identity.python_executable is not None
        assert run_pass.runtime_identity.specification_hash is not None
        assert run_pass.junit_xml_path and Path(run_pass.junit_xml_path).exists()
        assert run_pass.stdout_path and Path(run_pass.stdout_path).exists()
        assert run_pass.stderr_path and Path(run_pass.stderr_path).exists()
        # Evidence must live outside the analyzed fixture repo
        assert not Path(run_pass.evidence_dir).resolve().is_relative_to(FIXTURE_ROOT.resolve())

        # 2. Assertion failure fixture -> NOT green
        run_fail = testing_service.execute_suite(suite_fail.id)
        assert run_fail.status == RunStatus.FAILED
        assert run_fail.is_green is False
        assert run_fail.exit_code == 1
        assert run_fail.total == 2
        assert run_fail.passed == 1
        assert run_fail.failed == 1
        failed_items = [i for i in run_fail.items if i.status == TestItemStatus.FAILED]
        assert len(failed_items) == 1
        assert "Deliberate mismatch" in (failed_items[0].message or "") or "Deliberate mismatch" in (
            failed_items[0].traceback or ""
        )

        # 3. No tests collected fixture -> NOT green (pytest exit 5)
        run_empty = testing_service.execute_suite(suite_empty.id)
        assert run_empty.status == RunStatus.NO_TESTS
        assert run_empty.is_green is False
        assert run_empty.exit_code == 5
        assert run_empty.total == 0

        # 4. Run comparison: like-for-like on same suite (two saved pass runs)
        run_pass_2 = testing_service.execute_suite(suite_pass.id)
        cmp_same = testing_service.compare_runs(run_pass.id, run_pass_2.id)
        assert cmp_same.comparable is True
        assert cmp_same.comparability_warnings == []
        assert cmp_same.regressions == []
        assert cmp_same.count_deltas == {
            "total": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
        }

        # 5. Run comparison across different suites flags comparability warning
        cmp_diff = testing_service.compare_runs(run_pass.id, run_fail.id)
        assert cmp_diff.comparable is False
        assert any("different suites" in w for w in cmp_diff.comparability_warnings)
        assert cmp_diff.baseline_status == RunStatus.PASSED
        assert cmp_diff.candidate_status == RunStatus.FAILED
        assert cmp_diff.count_deltas["failed"] == 1

    def test_missing_ulvo_connector_and_unapproved_suite_are_blocked(self, tmp_path: Path) -> None:
        no_ulvo_proj = tmp_path / "no_ulvo"
        (no_ulvo_proj / "tests").mkdir(parents=True)
        (no_ulvo_proj / "tests" / "test_x.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

        db = Database(tmp_path / "blocked.db")
        project_service = ProjectService(db)
        testing_service = TestingService(db, project_service)

        proj = project_service.register(no_ulvo_proj, name="NoULVO")
        defn = testing_service.create_definition("pytest-basic", adapter="pytest", target_pattern="tests")

        unapproved = testing_service.register_suite(
            proj.id, defn.id, name="unapproved-suite", target_path="tests/test_x.py", approved=False
        )
        run_unapproved = testing_service.execute_suite(unapproved.id)
        assert run_unapproved.status == RunStatus.BLOCKED
        assert run_unapproved.is_green is False
        assert "not approved" in (run_unapproved.notes or "").lower()

        approved_no_ulvo = testing_service.register_suite(
            proj.id, defn.id, name="missing-ulvo-suite", target_path="tests/test_x.py", approved=True
        )
        run_blocked = testing_service.execute_suite(approved_no_ulvo.id, execution_mode="ulvo")
        assert run_blocked.status == RunStatus.BLOCKED
        assert run_blocked.is_green is False
        assert "missing ulvo connector" in (run_blocked.notes or "").lower()

        # Comparing two blocked runs must NOT report comparable=True
        run_blocked_2 = testing_service.execute_suite(approved_no_ulvo.id, execution_mode="ulvo")
        cmp_blocked = testing_service.compare_runs(run_blocked.id, run_blocked_2.id)
        assert cmp_blocked.comparable is False
        assert any("Non-comparable execution status" in w for w in cmp_blocked.comparability_warnings)

    def test_cli_run_execute_and_compare_outside_checkout(self, tmp_path: Path) -> None:
        db_file = tmp_path / "cli_slice.db"

        def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-m", "utavo", "--db-path", str(db_file), *args],
                capture_output=True,
                text=True,
                cwd=str(tmp_path),
            )

        p_res = run_cli("project", "add", str(FIXTURE_ROOT), "--name", "Fixture", "--json")
        assert p_res.returncode == 0, p_res.stderr
        pid = json.loads(p_res.stdout)["id"]

        d_res = run_cli("def", "add", "pytest-unit", "--adapter", "pytest", "--target", "tests", "--json")
        assert d_res.returncode == 0, d_res.stderr
        did = json.loads(d_res.stdout)["id"]

        s_pass = run_cli("suite", "add", pid, did, "--name", "pass", "--target", "tests/test_pass.py", "--approve", "--json")
        assert s_pass.returncode == 0, s_pass.stderr
        sid_pass = json.loads(s_pass.stdout)["id"]

        s_fail = run_cli("suite", "add", pid, did, "--name", "fail", "--target", "tests/test_fail.py", "--approve", "--json")
        assert s_fail.returncode == 0, s_fail.stderr
        sid_fail = json.loads(s_fail.stdout)["id"]

        r_pass = run_cli("run", "execute", sid_pass, "--json")
        assert r_pass.returncode == 0, r_pass.stderr
        run_pass_data = json.loads(r_pass.stdout)
        assert run_pass_data["status"] == "passed"

        r_fail = run_cli("run", "execute", sid_fail, "--json")
        assert r_fail.returncode == 1
        run_fail_data = json.loads(r_fail.stdout)
        assert run_fail_data["status"] == "failed"

        cmp_res = run_cli("run", "compare", run_pass_data["id"], run_fail_data["id"], "--json")
        assert cmp_res.returncode == 0, cmp_res.stderr
        cmp_data = json.loads(cmp_res.stdout)
        assert cmp_data["baseline_status"] == "passed"
        assert cmp_data["candidate_status"] == "failed"
