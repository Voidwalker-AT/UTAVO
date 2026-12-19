"""Fail-closed CI JUnit, exit-code, job-conclusion, and artifact-manifest gate."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import xml.etree.ElementTree as ET


def validate_junit(
    junit_path: pathlib.Path,
    *,
    pytest_exit_code: int,
    min_tests: int = 1,
    min_passed: int = 1,
    require_suites: list[str] | None = None,
) -> tuple[bool, dict]:
    reasons: list[str] = []
    if pytest_exit_code != 0:
        reasons.append(f"pytest_exit_code_nonzero:{pytest_exit_code}")

    if not junit_path.is_file():
        reasons.append(f"junit_missing:{junit_path}")
        return False, {"ok": False, "reasons": reasons}

    try:
        root = ET.parse(junit_path).getroot()
    except Exception as exc:
        reasons.append(f"junit_malformed:{exc}")
        return False, {"ok": False, "reasons": reasons}

    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    if not suites:
        reasons.append("junit_no_testsuites")
        return False, {"ok": False, "reasons": reasons}

    tests = sum(int(s.attrib.get("tests", 0)) for s in suites)
    failures = sum(int(s.attrib.get("failures", 0)) for s in suites)
    errors = sum(int(s.attrib.get("errors", 0)) for s in suites)
    skipped = sum(int(s.attrib.get("skipped", 0)) for s in suites)
    passed = tests - failures - errors - skipped

    if tests == 0:
        reasons.append("zero_tests_executed")
    if tests < min_tests:
        reasons.append(f"insufficient_tests:{tests}<{min_tests}")
    if failures > 0:
        reasons.append(f"junit_failures_nonzero:{failures}")
    if errors > 0:
        reasons.append(f"junit_errors_nonzero:{errors}")
    if passed <= 0 and tests > 0:
        reasons.append("all_tests_skipped_or_nonpassing")
    if passed < min_passed:
        reasons.append(f"insufficient_passed:{passed}<{min_passed}")

    tc_names = [
        f"{tc.attrib.get('classname', '')}::{tc.attrib.get('name', '')}"
        for tc in root.iter("testcase")
    ]
    for req in (require_suites or []):
        if not any(req in name for name in tc_names):
            reasons.append(f"missing_required_suite:{req}")

    summary = {
        "ok": len(reasons) == 0,
        "pytest_exit_code": pytest_exit_code,
        "tests": tests,
        "passed": passed,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "reasons": reasons,
    }
    return len(reasons) == 0, summary


def validate_jobs(jobs_json_path: pathlib.Path, required_jobs: list[str]) -> tuple[bool, dict]:
    reasons: list[str] = []
    if not jobs_json_path.is_file():
        return False, {"ok": False, "reasons": [f"jobs_json_missing:{jobs_json_path}"]}
    data = json.loads(jobs_json_path.read_text(encoding="utf-8"))
    for job in required_jobs:
        conc = data.get(job)
        if conc != "success":
            reasons.append(f"mandatory_job_not_success:{job}={conc}")
    return len(reasons) == 0, {"ok": len(reasons) == 0, "jobs": data, "reasons": reasons}


def validate_sha256sums(manifest_path: pathlib.Path) -> tuple[bool, dict]:
    reasons: list[str] = []
    if not manifest_path.is_file():
        return False, {"ok": False, "reasons": [f"manifest_missing:{manifest_path}"]}
    base = manifest_path.parent
    checked = 0
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            reasons.append(f"malformed_manifest_line:{line}")
            continue
        exp, fname = parts[0].lower(), parts[1].strip()
        fp = base / fname
        if not fp.is_file():
            reasons.append(f"missing_artifact:{fname}")
            continue
        act = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
        if act != exp:
            reasons.append(f"sha256_mismatch:{fname}")
        checked += 1
    if checked == 0:
        reasons.append("empty_manifest")
    return len(reasons) == 0, {"ok": len(reasons) == 0, "checked": checked, "reasons": reasons}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed CI verification gate")
    ap.add_argument("--junit", type=pathlib.Path)
    ap.add_argument("--pytest-exit-code", type=int, default=0)
    ap.add_argument("--min-tests", type=int, default=1)
    ap.add_argument("--min-passed", type=int, default=1)
    ap.add_argument("--require-suite", action="append", default=[])
    ap.add_argument("--jobs-json", type=pathlib.Path)
    ap.add_argument("--require-job", action="append", default=[])
    ap.add_argument("--sha256sums", type=pathlib.Path)
    args = ap.parse_args(argv)

    overall_ok = True
    report: dict = {}

    if args.junit is not None:
        ok, res = validate_junit(
            args.junit,
            pytest_exit_code=args.pytest_exit_code,
            min_tests=args.min_tests,
            min_passed=args.min_passed,
            require_suites=args.require_suite,
        )
        overall_ok = overall_ok and ok
        report["junit"] = res

    if args.jobs_json is not None:
        ok, res = validate_jobs(args.jobs_json, args.require_job)
        overall_ok = overall_ok and ok
        report["jobs"] = res

    if args.sha256sums is not None:
        ok, res = validate_sha256sums(args.sha256sums)
        overall_ok = overall_ok and ok
        report["artifacts"] = res

    report["overall_ok"] = overall_ok
    print(json.dumps(report, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
