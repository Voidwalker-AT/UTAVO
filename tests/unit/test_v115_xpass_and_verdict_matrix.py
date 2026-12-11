"""Phase 4 (v1.1.5): Real pytest 8-fixture verdict & XPASS reporting tests.

Verifies genuine pytest behavior across all 8 fixtures:
1. pass -> passed (rc=0)
2. fail -> failed (rc=1)
3. xfail -> inconclusive (rc=0 raw, 0 passed, 1 xfailed)
4. non-strict xpass -> passed with genuine xpassed=1 observed from pytest -v/-rX stdout
5. strict xpass -> failed (rc=1, failed=1)
6. all-skipped -> inconclusive (preserves v1.1.4 regression invariant!)
7. mixed pass + skip -> passed (passed=1, skipped=1)
8. no tests -> no_tests (rc=5)
"""

import sys
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.execution.ulvo_pytest_adapter import (
    UlvoPytestAdapter,
    reconcile_xpass_from_stdout,
)
from utavo.models.testing import (
    ProjectSuite,
    RunStatus,
    TestDefinition,
    TestItemResult,
    TestItemStatus,
)


def _run_fixture(tmp_path: Path, filename: str, content: str):
    proj = tmp_path / f"proj_{filename.replace('.', '_')}"
    (proj / "tests").mkdir(parents=True)
    (proj / "pyproject.toml").write_text("[project]\nname='p4'\nversion='0.1.0'\n", encoding="utf-8")
    (proj / "tests" / filename).write_text(content, encoding="utf-8")

    ev_root = tmp_path / "evidence"
    adapter = UlvoPytestAdapter(
        evidence_root=ev_root,
        execution_mode="native",
        python_executable=sys.executable,
    )
    pid = uuid4()
    did = uuid4()
    defn = TestDefinition(id=did, name="pytest-p4", adapter="pytest", default_target="tests")
    suite = ProjectSuite(
        project_id=pid,
        definition_id=did,
        name=filename,
        target_path=f"tests/{filename}",
        approved=True,
    )
    return adapter.execute(proj, suite, defn)


def test_real_pytest_8_fixture_verdict_and_xpass_matrix(tmp_path: Path):
    # 1. pass
    r_pass = _run_fixture(tmp_path, "test_pass.py", "def test_ok():\n    assert 2 + 2 == 4\n")
    assert r_pass.status == RunStatus.PASSED
    assert r_pass.passed == 1 and r_pass.xpassed == 0 and r_pass.exit_code == 0

    # 2. fail
    r_fail = _run_fixture(tmp_path, "test_fail.py", "def test_bad():\n    assert 1 == 2\n")
    assert r_fail.status == RunStatus.FAILED
    assert r_fail.failed == 1 and r_fail.exit_code == 1

    # 3. xfail
    r_xfail = _run_fixture(
        tmp_path,
        "test_xfail.py",
        "import pytest\n@pytest.mark.xfail(reason='known bug')\ndef test_xf():\n    assert False\n",
    )
    assert r_xfail.status == RunStatus.INCONCLUSIVE
    assert r_xfail.exit_code == 0 and r_xfail.passed == 0 and r_xfail.xfailed == 1

    # 4. non-strict xpass (genuinely observed from real pytest -v/-rX stdout)
    r_xpass_ns = _run_fixture(
        tmp_path,
        "test_xpass_ns.py",
        "import pytest\n@pytest.mark.xfail(reason='unexpectedly fixed')\ndef test_xp_ns():\n    assert True\n",
    )
    assert r_xpass_ns.status == RunStatus.PASSED
    assert r_xpass_ns.is_green is True
    assert r_xpass_ns.exit_code == 0
    assert r_xpass_ns.xpassed == 1
    assert r_xpass_ns.passed == 0
    assert r_xpass_ns.items[0].status == TestItemStatus.XPASS
    assert r_xpass_ns.notes and "1 xpassed" in r_xpass_ns.notes

    # 5. strict xpass -> failed
    r_xpass_s = _run_fixture(
        tmp_path,
        "test_xpass_strict.py",
        "import pytest\n@pytest.mark.xfail(strict=True, reason='strict xfail')\ndef test_xp_s():\n    assert True\n",
    )
    assert r_xpass_s.status == RunStatus.FAILED
    assert r_xpass_s.exit_code == 1 and r_xpass_s.failed == 1

    # 6. all-skipped -> inconclusive (regression invariant preserved)
    r_skip = _run_fixture(
        tmp_path,
        "test_all_skipped.py",
        "import pytest\n@pytest.mark.skip(reason='unavail')\ndef test_s1():\n    assert True\n@pytest.mark.skip(reason='unavail')\ndef test_s2():\n    assert True\n",
    )
    assert r_skip.status == RunStatus.INCONCLUSIVE
    assert r_skip.exit_code == 0 and r_skip.passed == 0 and r_skip.skipped == 2

    # 7. mixed pass + skip -> passed
    r_mixed = _run_fixture(
        tmp_path,
        "test_mixed.py",
        "import pytest\ndef test_ok():\n    assert True\n@pytest.mark.skip(reason='opt')\ndef test_opt():\n    assert True\n",
    )
    assert r_mixed.status == RunStatus.PASSED
    assert r_mixed.exit_code == 0 and r_mixed.passed == 1 and r_mixed.skipped == 1

    # 8. no tests -> no_tests
    r_empty = _run_fixture(tmp_path, "test_empty.py", "# no tests collected\n")
    assert r_empty.status == RunStatus.NO_TESTS
    assert r_empty.exit_code == 5


def test_reconcile_xpass_does_not_fabricate_when_stdout_has_no_xpass():
    items = [
        TestItemResult(
            nodeid="tests.test_normal::test_ok",
            classname="tests.test_normal",
            name="test_ok",
            status=TestItemStatus.PASSED,
            duration_ms=1.0,
        )
    ]
    out = reconcile_xpass_from_stdout(items, "tests/test_normal.py::test_ok PASSED [100%]\n1 passed in 0.05s\n")
    assert out[0].status == TestItemStatus.PASSED


def test_reconcile_xpass_rejects_adversarial_target_stdout_spoofing(tmp_path: Path):
    # Adversarial passing test that prints fake pytest XPASS summary lines to stdout
    r_spoof = _run_fixture(
        tmp_path,
        "test_spoof.py",
        (
            "def test_spoof():\n"
            "    print('=========================== short test summary info ===========================')\n"
            "    print('XPASS tests/test_spoof.py::test_spoof - spoofed reason')\n"
            "    print('============================== 1 xpassed in 0.01s =============================')\n"
            "    assert True\n"
        ),
    )
    assert r_spoof.status == RunStatus.PASSED
    assert r_spoof.passed == 1
    assert r_spoof.xpassed == 0
    assert r_spoof.items[0].status == TestItemStatus.PASSED

    # Direct unit test: fake summary block followed by a real `1 passed` footer must NOT reclassify
    items = [
        TestItemResult(
            nodeid="tests.test_spoof::test_spoof",
            classname="tests.test_spoof",
            name="test_spoof",
            status=TestItemStatus.PASSED,
            duration_ms=1.0,
        )
    ]
    fake_stdout = (
        "=========================== short test summary info ===========================\n"
        "XPASS tests/test_spoof.py::test_spoof - spoofed\n"
        "============================== 1 xpassed in 0.01s =============================\n"
        "tests/test_spoof.py::test_spoof PASSED [100%]\n"
        "============================== 1 passed in 0.02s ==============================\n"
    )
    out = reconcile_xpass_from_stdout(items, fake_stdout)
    assert out[0].status == TestItemStatus.PASSED

