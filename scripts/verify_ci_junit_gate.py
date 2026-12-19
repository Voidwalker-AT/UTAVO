"""Fail-closed CI JUnit, unique test identity, skip policy, job-conclusion, and artifact-manifest gate."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import pathlib
import re
import xml.etree.ElementTree as ET

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def validate_junit(
    junit_path: pathlib.Path,
    *,
    pytest_exit_code: int,
    min_tests: int = 1,
    min_passed: int = 1,
    require_suites: list[str] | None = None,
    require_tests: list[str] | None = None,
    allowed_skip_tests: list[str] | None = None,
    max_skips: int | None = None,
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

    declared_tests = sum(int(s.attrib.get("tests", 0)) for s in suites)
    declared_failures = sum(int(s.attrib.get("failures", 0)) for s in suites)
    declared_errors = sum(int(s.attrib.get("errors", 0)) for s in suites)
    declared_skipped = sum(int(s.attrib.get("skipped", 0)) for s in suites)

    tc_status: dict[str, str] = {}
    duplicates: list[str] = []
    actual_tests = actual_failures = actual_errors = actual_skipped = actual_passed = 0
    for s in suites:
        for tc in s.findall("testcase"):
            actual_tests += 1
            full_id = f"{tc.attrib.get('classname', '')}::{tc.attrib.get('name', '')}"
            if full_id in tc_status:
                duplicates.append(full_id)
            if tc.find("failure") is not None:
                actual_failures += 1
                tc_status[full_id] = "failed"
            elif tc.find("error") is not None:
                actual_errors += 1
                tc_status[full_id] = "error"
            elif tc.find("skipped") is not None:
                actual_skipped += 1
                tc_status[full_id] = "skipped"
            else:
                actual_passed += 1
                tc_status[full_id] = "passed"

    if duplicates:
        reasons.append(f"duplicate_test_identities:{len(duplicates)}:{sorted(set(duplicates))[:5]}")

    if (
        declared_tests != actual_tests
        or declared_failures != actual_failures
        or declared_errors != actual_errors
        or declared_skipped != actual_skipped
    ):
        reasons.append(
            f"suite_total_mismatch:declared=({declared_tests},{declared_failures},{declared_errors},{declared_skipped})"
            f"!=actual=({actual_tests},{actual_failures},{actual_errors},{actual_skipped})"
        )

    unique_tests = len(tc_status)
    unique_passed = sum(1 for st in tc_status.values() if st == "passed")

    if unique_tests == 0:
        reasons.append("zero_tests_executed")
    if unique_tests < min_tests:
        reasons.append(f"insufficient_unique_tests:{unique_tests}<{min_tests}")
    if actual_failures > 0:
        reasons.append(f"junit_failures_nonzero:{actual_failures}")
    if actual_errors > 0:
        reasons.append(f"junit_errors_nonzero:{actual_errors}")
    if unique_passed <= 0 and unique_tests > 0:
        reasons.append("all_tests_skipped_or_nonpassing")
    if unique_passed < min_passed:
        reasons.append(f"insufficient_unique_passed:{unique_passed}<{min_passed}")
    if max_skips is not None and actual_skipped > max_skips:
        reasons.append(f"skipped_exceeds_policy:{actual_skipped}>{max_skips}")

    for req_test in (require_tests or []):
        st = tc_status.get(req_test)
        if st is None:
            reasons.append(f"missing_required_test:{req_test}")
        elif st != "passed":
            reasons.append(f"required_test_not_passed:{req_test}={st}")

    for req in (require_suites or []):
        matched_passed = [
            k for k, st in tc_status.items()
            if st == "passed" and (
                k.split("::", 1)[0] == req
                or k.split("::", 1)[0].startswith(req + ".")
            )
        ]
        if not matched_passed:
            reasons.append(f"missing_or_nonpassing_required_suite:{req}")

    if allowed_skip_tests is not None:
        allowed_set = set(allowed_skip_tests)
        for k, st in tc_status.items():
            if st == "skipped" and k not in allowed_set:
                reasons.append(f"unpermitted_skip:{k}")

    summary = {
        "ok": len(reasons) == 0,
        "pytest_exit_code": pytest_exit_code,
        "tests": actual_tests,
        "unique_tests": unique_tests,
        "passed": actual_passed,
        "unique_passed": unique_passed,
        "failures": actual_failures,
        "errors": actual_errors,
        "skipped": actual_skipped,
        "duplicate_count": len(duplicates),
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


def validate_sha256sums(
    manifest_path: pathlib.Path,
    *,
    expected_entries: dict[str, str] | None = None,
    required_patterns: list[str] | None = None,
) -> tuple[bool, dict]:
    reasons: list[str] = []
    if not manifest_path.is_file():
        return False, {"ok": False, "reasons": [f"manifest_missing:{manifest_path}"]}
    base = manifest_path.parent.resolve()
    checked = 0
    seen: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            reasons.append(f"malformed_manifest_line:{line}")
            continue
        exp, raw_fname = parts[0].lower(), parts[1].strip().lstrip("*")
        if not _HEX64.match(exp):
            reasons.append(f"invalid_sha256_format:{raw_fname}")
            continue
        # Canonical path containment & anti-traversal
        rel = pathlib.PurePosixPath(raw_fname.replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts or ":" in raw_fname:
            reasons.append(f"unsafe_manifest_path:{raw_fname}")
            continue
        if raw_fname in seen:
            reasons.append(f"duplicate_manifest_entry:{raw_fname}")
            continue
        fp = base / raw_fname
        try:
            resolved = fp.resolve(strict=True)
        except Exception:
            reasons.append(f"missing_artifact:{raw_fname}")
            continue
        if not resolved.is_relative_to(base) or fp.is_symlink():
            reasons.append(f"path_escape_outside_artifact_dir:{raw_fname}")
            continue
        if not resolved.is_file():
            reasons.append(f"not_a_regular_file:{raw_fname}")
            continue
        act = hashlib.sha256(resolved.read_bytes()).hexdigest().lower()
        if act != exp:
            reasons.append(f"sha256_mismatch:{raw_fname}")
        seen[raw_fname] = act
        checked += 1
    if checked == 0:
        reasons.append("empty_manifest")
    for req_name, req_sha in (expected_entries or {}).items():
        if req_name not in seen:
            reasons.append(f"missing_expected_artifact:{req_name}")
        elif req_sha and seen[req_name] != req_sha.lower():
            reasons.append(f"candidate_artifact_mismatch:{req_name}")
    for pat in (required_patterns or []):
        if not any(fnmatch.fnmatch(fname, pat) for fname in seen):
            reasons.append(f"missing_required_artifact_pattern:{pat}")
    return len(reasons) == 0, {"ok": len(reasons) == 0, "checked": checked, "reasons": reasons}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed CI verification gate")
    ap.add_argument("--junit", type=pathlib.Path)
    ap.add_argument("--pytest-exit-code", type=int, default=0)
    ap.add_argument("--min-tests", type=int, default=1)
    ap.add_argument("--min-passed", type=int, default=1)
    ap.add_argument("--max-skips", type=int, default=None)
    ap.add_argument("--require-suite", action="append", default=[])
    ap.add_argument("--require-test", action="append", default=[])
    ap.add_argument("--allowed-skip-test", action="append", default=None)
    ap.add_argument("--jobs-json", type=pathlib.Path)
    ap.add_argument("--require-job", action="append", default=[])
    ap.add_argument("--sha256sums", type=pathlib.Path)
    ap.add_argument("--require-pattern", action="append", default=[])
    args = ap.parse_args(argv)

    if args.junit is None and args.jobs_json is None and args.sha256sums is None:
        print(json.dumps({"ok": False, "reasons": ["no_verification_inputs_provided"]}, indent=2))
        return 1

    overall_ok = True
    report: dict = {}

    if args.junit is not None:
        ok, res = validate_junit(
            args.junit,
            pytest_exit_code=args.pytest_exit_code,
            min_tests=args.min_tests,
            min_passed=args.min_passed,
            require_suites=args.require_suite,
            require_tests=args.require_test,
            allowed_skip_tests=args.allowed_skip_test,
            max_skips=args.max_skips,
        )
        report["junit"] = res
        overall_ok = overall_ok and ok

    if args.jobs_json is not None:
        ok, res = validate_jobs(args.jobs_json, args.require_job)
        report["jobs"] = res
        overall_ok = overall_ok and ok

    if args.sha256sums is not None:
        ok, res = validate_sha256sums(args.sha256sums, required_patterns=args.require_pattern)
        report["sha256sums"] = res
        overall_ok = overall_ok and ok

    print(json.dumps({"ok": overall_ok, **report}, indent=2))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
