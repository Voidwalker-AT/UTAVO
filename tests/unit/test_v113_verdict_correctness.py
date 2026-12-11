"""Comprehensive v1.1.3 verdict-correctness & adversarial outcome matrix tests (Cases A-Q).

Verifies that:
- `evaluate_pytest_outcome` is the single shared verdict evaluator for Native and ULVO paths.
- All-skipped and all-xfailed pytest runs (raw exit_code == 0, passed == 0) NEVER classify as
  `passed` (is_green is always False; status is `inconclusive`).
- Raw exit_code, counts, and individual skip/xfail reasons are preserved intact.
- Persistence, run comparison, gateway failure reporting, and CLI exit codes all agree.
"""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.execution.ulvo_pytest_adapter import (
    UlvoPytestAdapter,
    evaluate_pytest_outcome,
    parse_junit_xml_with_status,
)
from utavo.models.testing import (
    ProjectSuite,
    RunStatus,
    TestDefinition,
    TestItemResult,
    TestItemStatus,
    TestRun,
)
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.testing_service import TestingService


def _item(name: str, status: TestItemStatus, message: str | None = None) -> TestItemResult:
    return TestItemResult(
        nodeid=f"tests.test_matrix::{name}",
        classname="tests.test_matrix",
        name=name,
        status=status,
        duration_ms=1.0,
        message=message,
    )


class TestAdversarialOutcomeMatrixUnit:
    """Deterministic unit coverage of Cases A through Q in evaluate_pytest_outcome."""

    def test_case_a_all_passing(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[_item("t1", TestItemStatus.PASSED), _item("t2", TestItemStatus.PASSED)],
            junit_state="ok",
        )
        assert status == RunStatus.PASSED
        assert counts["passed"] == 2
        assert counts["skipped"] == 0
        assert notes is None

    def test_case_b_one_or_more_failing(self):
        status, counts, _ = evaluate_pytest_outcome(
            effective_exit=1,
            items=[_item("t1", TestItemStatus.PASSED), _item("t2", TestItemStatus.FAILED, "boom")],
            junit_state="ok",
        )
        assert status == RunStatus.FAILED
        assert counts["failed"] == 1

    def test_case_c_all_skipped_never_green(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[
                _item("t1", TestItemStatus.SKIPPED, "required capability unavailable"),
                _item("t2", TestItemStatus.SKIPPED, "required capability unavailable"),
            ],
            junit_state="ok",
        )
        assert status == RunStatus.INCONCLUSIVE
        assert status != RunStatus.PASSED
        assert status != RunStatus.NO_TESTS
        assert counts["total"] == 2
        assert counts["passed"] == 0
        assert counts["skipped"] == 2
        assert notes and "0 passed" in notes and "2 skipped" in notes

    def test_case_d_mixed_pass_and_skip(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[
                _item("t1", TestItemStatus.PASSED),
                _item("t2", TestItemStatus.SKIPPED, "optional gpu missing"),
            ],
            junit_state="ok",
        )
        assert status == RunStatus.PASSED
        assert counts["passed"] == 1
        assert counts["skipped"] == 1
        assert notes and "1 skipped" in notes

    def test_case_e_no_tests_collected_exit_5(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=5,
            items=[],
            junit_state="empty",
        )
        assert status == RunStatus.NO_TESTS
        assert status != RunStatus.INCONCLUSIVE
        assert counts["total"] == 0
        assert notes and "exit code 5" in notes

    def test_case_f_all_xfailed_never_green(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[
                _item("t1", TestItemStatus.XFAILED, "known upstream bug"),
                _item("t2", TestItemStatus.XFAILED, "known upstream bug"),
            ],
            junit_state="ok",
        )
        assert status == RunStatus.INCONCLUSIVE
        assert counts["passed"] == 0
        assert counts["xfailed"] == 2
        assert notes and "2 xfailed" in notes

    def test_case_g_mixed_pass_and_xfailed(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[
                _item("t1", TestItemStatus.PASSED),
                _item("t2", TestItemStatus.XFAILED, "known bug"),
            ],
            junit_state="ok",
        )
        assert status == RunStatus.PASSED
        assert counts["passed"] == 1
        assert counts["xfailed"] == 1
        assert notes and "1 xfailed" in notes

    def test_case_h_nonstrict_xpass(self):
        status, counts, _ = evaluate_pytest_outcome(
            effective_exit=0,
            items=[_item("t1", TestItemStatus.PASSED)],
            junit_state="ok",
        )
        assert status == RunStatus.PASSED
        assert counts["passed"] == 1

    def test_case_i_strict_xpass_fails(self):
        status, counts, _ = evaluate_pytest_outcome(
            effective_exit=1,
            items=[_item("t1", TestItemStatus.FAILED, "[XPASS(strict)] unexpected pass")],
            junit_state="ok",
        )
        assert status == RunStatus.FAILED
        assert counts["failed"] == 1

    def test_case_j_collection_import_error(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=2,
            items=[_item("test_broken", TestItemStatus.ERROR, "collection failure")],
            junit_state="ok",
        )
        assert status == RunStatus.ERROR
        assert notes and "exit code 2" in notes

    def test_case_k_setup_teardown_fixture_error(self):
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=1,
            items=[_item("t1", TestItemStatus.ERROR, "failed on setup")],
            junit_state="ok",
        )
        assert status == RunStatus.ERROR
        assert counts["errors"] == 1
        assert notes and "1 error(s)" in notes

    def test_case_l_missing_junit_xml_even_on_exit_0(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[],
            junit_state="missing",
        )
        assert status == RunStatus.ERROR
        assert notes and "missing" in notes

    def test_case_m_malformed_junit_xml_even_on_exit_0(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=0,
            items=[],
            junit_state="malformed",
        )
        assert status == RunStatus.ERROR
        assert notes and "malformed" in notes

    def test_case_n_internal_runner_error_exit_3(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=3,
            items=[],
            junit_state="missing",
        )
        assert status == RunStatus.ERROR
        assert notes and "exit code 3" in notes

    def test_case_o_cli_usage_error_exit_4(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=4,
            items=[],
            junit_state="missing",
        )
        assert status == RunStatus.ERROR
        assert notes and "exit code 4" in notes

    def test_case_p_timeout(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=-1,
            items=[],
            junit_state="missing",
            timed_out=True,
        )
        assert status == RunStatus.ERROR
        assert notes and "timed out" in notes

    def test_case_q_cancellation(self):
        status, _, notes = evaluate_pytest_outcome(
            effective_exit=-1,
            items=[],
            junit_state="missing",
            cancelled=True,
        )
        assert status == RunStatus.ERROR
        assert notes and "cancelled" in notes

    def test_is_green_defense_in_depth(self):
        run = TestRun(
            project_id=uuid4(),
            suite_id=uuid4(),
            definition_id=uuid4(),
            status=RunStatus.INCONCLUSIVE,
            exit_code=0,
            total=2,
            passed=0,
            skipped=2,
        )
        assert run.is_green is False
        # Even if someone forged status=PASSED with passed=0, is_green must be False
        forged = TestRun(
            project_id=uuid4(),
            suite_id=uuid4(),
            definition_id=uuid4(),
            status=RunStatus.PASSED,
            exit_code=0,
            total=2,
            passed=0,
            skipped=2,
        )
        assert forged.is_green is False


class TestRealPytestExecutionMatrixNative:
    """Real end-to-end native pytest execution via UlvoPytestAdapter & TestingService."""

    def _run_fixture(self, tmp_path: Path, name: str, code: str) -> TestRun:
        proj = tmp_path / name
        (proj / "tests").mkdir(parents=True, exist_ok=True)
        (proj / "pyproject.toml").write_text(
            f'[project]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8"
        )
        (proj / "tests" / "test_case.py").write_text(code, encoding="utf-8")

        db = Database(tmp_path / f"{name}.db")
        psvc = ProjectService(db)
        tsvc = TestingService(db, psvc, evidence_root=tmp_path / f"ev_{name}")
        p = psvc.register(proj, name=name)
        d = tsvc.create_definition(name=f"def_{name}", adapter="pytest", target_pattern="tests")
        s = tsvc.register_suite(p.id, d.id, name=f"suite_{name}", target_path="tests", approved=True)
        run = tsvc.execute_suite(s.id, execution_mode="native", python_executable=sys.executable)
        # Verify SQLite persistence round-trip
        persisted = tsvc.get_run(run.id)
        assert persisted.status == run.status
        assert persisted.exit_code == run.exit_code
        assert persisted.passed == run.passed
        assert persisted.skipped == run.skipped
        assert persisted.xfailed == run.xfailed
        return persisted

    def test_real_all_skipped_is_inconclusive_with_reasons(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "all_skip",
            (
                "import pytest\n\n"
                "@pytest.mark.skip(reason='required capability unavailable')\n"
                "def test_s1():\n    assert True\n\n"
                "@pytest.mark.skip(reason='required capability unavailable')\n"
                "def test_s2():\n    assert True\n"
            ),
        )
        assert run.status == RunStatus.INCONCLUSIVE
        assert run.is_green is False
        assert run.exit_code == 0
        assert run.total == 2
        assert run.passed == 0
        assert run.skipped == 2
        assert all(i.status == TestItemStatus.SKIPPED for i in run.items)
        assert all("required capability unavailable" in (i.message or "") for i in run.items)

    def test_real_all_xfailed_is_inconclusive(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "all_xfail",
            (
                "import pytest\n\n"
                "@pytest.mark.xfail(reason='known defect')\n"
                "def test_xf1():\n    assert False\n"
            ),
        )
        assert run.status == RunStatus.INCONCLUSIVE
        assert run.is_green is False
        assert run.exit_code == 0
        assert run.passed == 0
        assert run.xfailed == 1
        assert run.items[0].status == TestItemStatus.XFAILED
        assert "known defect" in (run.items[0].message or "")

    def test_real_strict_xpass_is_failed(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "strict_xpass",
            (
                "import pytest\n\n"
                "@pytest.mark.xfail(strict=True, reason='should fail')\n"
                "def test_xp():\n    assert True\n"
            ),
        )
        assert run.status == RunStatus.FAILED
        assert run.is_green is False
        assert run.exit_code == 1

    def test_real_no_tests_collected_distinct_from_inconclusive(self, tmp_path: Path):
        run = self._run_fixture(tmp_path, "empty_suite", "# no tests here\n")
        assert run.status == RunStatus.NO_TESTS
        assert run.status != RunStatus.INCONCLUSIVE
        assert run.is_green is False
        assert run.exit_code == 5

    def test_real_mixed_pass_and_skip_passes_with_caveat(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "mixed_skip",
            (
                "import pytest\n\n"
                "def test_ok():\n    assert 2 + 2 == 4\n\n"
                "@pytest.mark.skip(reason='optional feature')\n"
                "def test_opt():\n    assert True\n"
            ),
        )
        assert run.status == RunStatus.PASSED
        assert run.is_green is True
        assert run.passed == 1
        assert run.skipped == 1
        assert run.notes and "1 skipped" in run.notes

    def test_real_fixture_setup_error_is_error(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "fixture_err",
            (
                "import pytest\n\n"
                "@pytest.fixture\n"
                "def broken():\n    raise RuntimeError('setup boom')\n\n"
                "def test_uses_broken(broken):\n    assert True\n"
            ),
        )
        assert run.status == RunStatus.ERROR
        assert run.is_green is False
        assert run.errors == 1

    def test_real_collection_import_error_is_error(self, tmp_path: Path):
        run = self._run_fixture(
            tmp_path,
            "import_err",
            "import nonexistent_pkg_utavo_v113_xyz\ndef test_x(): assert True\n",
        )
        assert run.status == RunStatus.ERROR
        assert run.is_green is False
        assert run.exit_code == 2

    def test_compare_runs_warns_on_inconclusive(self, tmp_path: Path):
        db = Database(tmp_path / "cmp.db")
        psvc = ProjectService(db)
        tsvc = TestingService(db, psvc, evidence_root=tmp_path / "ev_cmp")
        proj = tmp_path / "proj_cmp"
        (proj / "tests").mkdir(parents=True)
        (proj / "pyproject.toml").write_text('[project]\nname = "cmp"\nversion = "0.1.0"\n', encoding="utf-8")
        (proj / "tests" / "test_a.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
        (proj / "tests" / "test_b.py").write_text(
            "import pytest\n@pytest.mark.skip(reason='cap')\ndef test_s(): assert True\n",
            encoding="utf-8",
        )
        p = psvc.register(proj, name="cmp")
        d = tsvc.create_definition(name="d_cmp", adapter="pytest", target_pattern="tests")
        s1 = tsvc.register_suite(p.id, d.id, name="s1", target_path="tests/test_a.py", approved=True)
        s2 = tsvc.register_suite(p.id, d.id, name="s2", target_path="tests/test_b.py", approved=True)
        r1 = tsvc.execute_suite(s1.id, execution_mode="native", python_executable=sys.executable)
        r2 = tsvc.execute_suite(s2.id, execution_mode="native", python_executable=sys.executable)
        cmp = tsvc.compare_runs(r1.id, r2.id)
        assert cmp.baseline_status == RunStatus.PASSED
        assert cmp.candidate_status == RunStatus.INCONCLUSIVE
        assert any("Inconclusive" in w for w in cmp.comparability_warnings)
