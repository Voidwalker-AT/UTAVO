"""Fixed pytest execution adapter routed strictly through an approved ULVO environment.

Key invariants:
- Never accepts arbitrary shell commands; builds fixed argv vectors only.
- Never falls back to system Python if ULVO or `.ulvo/manifest.toml` is missing.
- Never assumes `ulvo run --json` stdout is a single JSON document; cleanly
  separates child runner stdout from any trailing ULVO JSON envelope and stores
  JUnit XML evidence in a dedicated UTAVO-owned directory outside the target repo.
- Only `exit_code == 0` with `passed > 0`, `failed == 0`, `errors == 0`, and valid JUnit XML is `passed`.
- All-skipped or all-xfailed runs (`passed == 0`, `skipped > 0` or `xfailed > 0`, `exit_code == 0`) are `inconclusive` (never `passed`).
"""

import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from ..models.testing import (
    ProjectSuite,
    RunStatus,
    RuntimeIdentity,
    TestDefinition,
    TestItemResult,
    TestItemStatus,
    TestRun,
)


_REQUIRED_ULVO_ENVELOPE_KEYS = frozenset(
    {"schema_version", "exit_code", "duration_ms", "cleanup_verdict", "active_lease_state"}
)


def parse_ulvo_mixed_stdout(raw_stdout: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    """Separate child runner stdout from a trailing ULVO JSON envelope.

    In ULVO 1.2.0, `ulvo run --json` writes child process stdout followed by a
    JSON object containing `schema_version`, `exit_code`, `duration_ms`,
    `cleanup_verdict`, and `active_lease_state` on the same stream.
    This parser requires the full ULVO envelope key set and never lets a
    parsed envelope override a non-zero OS process exit code to 0.
    """
    if not raw_stdout:
        return "", None

    stripped = raw_stdout.rstrip()
    if not stripped.endswith("}"):
        return raw_stdout, None

    decoder = json.JSONDecoder()
    for idx in range(len(stripped) - 1, -1, -1):
        if stripped[idx] != "{":
            continue
        if idx > 0 and stripped[idx - 1] not in ("\n", "\r"):
            continue
        candidate = stripped[idx:]
        try:
            obj, end = decoder.raw_decode(candidate)
        except json.JSONDecodeError:
            continue
        if (
            end == len(candidate)
            and isinstance(obj, dict)
            and _REQUIRED_ULVO_ENVELOPE_KEYS.issubset(obj.keys())
            and isinstance(obj.get("schema_version"), int)
            and isinstance(obj.get("exit_code"), int)
        ):
            runner_stdout = raw_stdout[:idx]
            return runner_stdout, obj

    return raw_stdout, None


def parse_junit_xml_with_status(xml_path: Path) -> Tuple[List[TestItemResult], str]:
    """Parse pytest JUnit XML artifact and report evidence state.

    Returns (items, state) where state is one of: 'ok', 'empty', 'missing', 'malformed'.
    """
    if not xml_path.exists():
        return [], "missing"

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError:
        return [], "malformed"

    items: List[TestItemResult] = []
    for testcase in root.iter("testcase"):
        classname = testcase.attrib.get("classname", "")
        name = testcase.attrib.get("name", "unknown")
        nodeid = f"{classname}::{name}" if classname else name
        try:
            duration_ms = float(testcase.attrib.get("time", "0")) * 1000.0
        except ValueError:
            duration_ms = 0.0

        failure = testcase.find("failure")
        error = testcase.find("error")
        skipped = testcase.find("skipped")

        if failure is not None:
            items.append(
                TestItemResult(
                    nodeid=nodeid,
                    classname=classname,
                    name=name,
                    status=TestItemStatus.FAILED,
                    duration_ms=duration_ms,
                    message=failure.attrib.get("message"),
                    traceback=(failure.text or "").strip() or None,
                )
            )
        elif error is not None:
            items.append(
                TestItemResult(
                    nodeid=nodeid,
                    classname=classname,
                    name=name,
                    status=TestItemStatus.ERROR,
                    duration_ms=duration_ms,
                    message=error.attrib.get("message"),
                    traceback=(error.text or "").strip() or None,
                )
            )
        elif skipped is not None:
            skipped_type = (skipped.attrib.get("type") or "").strip().lower()
            item_status = (
                TestItemStatus.XFAILED
                if skipped_type == "pytest.xfail"
                else TestItemStatus.SKIPPED
            )
            reason_msg = skipped.attrib.get("message") or (skipped.text or "").strip() or None
            items.append(
                TestItemResult(
                    nodeid=nodeid,
                    classname=classname,
                    name=name,
                    status=item_status,
                    duration_ms=duration_ms,
                    message=reason_msg,
                )
            )
        else:
            items.append(
                TestItemResult(
                    nodeid=nodeid,
                    classname=classname,
                    name=name,
                    status=TestItemStatus.PASSED,
                    duration_ms=duration_ms,
                )
            )

    return items, ("ok" if items else "empty")


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_XPASS_SUMMARY_RE = re.compile(r"^XPASS\s+(\S+::\S+)(?:\s+(.*))?$")
_SHORT_SUMMARY_HEADER_RE = re.compile(r"^=+\s+short test summary info\s+=+$")
_PYTEST_FOOTER_RE = re.compile(r"^=+\s+.*\bin\s+[\d.]+s(?:\s+\([^)]*\))?\s*=+$")
_PYTEST_FOOTER_XPASS_RE = re.compile(r"\b(\d+)\s+xpassed\b")


def _normalize_pytest_node_key(nodeid: str) -> str:
    """Normalize both `tests/test_x.py::test_fn` and `tests.test_x::test_fn` to a common key."""
    parts = nodeid.strip().split("::")
    head = parts[0].replace("\\", "/").strip()
    if head.endswith(".py"):
        head = head[:-3]
    head = head.replace("/", ".")
    return "::".join([head, *parts[1:]])


def reconcile_xpass_from_stdout(
    items: List[TestItemResult], runner_stdout: str
) -> List[TestItemResult]:
    """Reclassify bare-PASSED JUnit items that pytest genuinely reported as non-strict XPASS.

    Pytest's JUnit XML writes non-strict XPASS tests as bare `<testcase />` elements
    indistinguishable from normal passes. To prevent arbitrary target stdout from spoofing
    XPASS verdicts, this parser ONLY accepts `XPASS <nodeid>` lines inside pytest's final
    authoritative `short test summary info` block immediately preceding a final pytest
    summary footer that itself declares `N xpassed` (with `N >= 1`), and never reclassifies
    more items than `N`.
    """
    if not items or not runner_stdout:
        return items
    clean = _ANSI_ESCAPE_RE.sub("", runner_stdout)
    lines = [ln.strip() for ln in clean.splitlines()]

    # Locate the final authoritative pytest summary footer from the bottom.
    footer_idx: Optional[int] = None
    for idx in range(len(lines) - 1, -1, -1):
        if _PYTEST_FOOTER_RE.match(lines[idx]):
            footer_idx = idx
            break
    if footer_idx is None:
        return items

    footer_xpass = _PYTEST_FOOTER_XPASS_RE.search(lines[footer_idx])
    if not footer_xpass:
        return items
    expected_xpass_count = int(footer_xpass.group(1))
    if expected_xpass_count <= 0:
        return items

    # Locate the last `short test summary info` header strictly before the final footer.
    summary_start: Optional[int] = None
    for idx in range(footer_idx - 1, -1, -1):
        if _SHORT_SUMMARY_HEADER_RE.match(lines[idx]):
            summary_start = idx + 1
            break
    if summary_start is None:
        return items

    observed: Dict[str, Optional[str]] = {}
    for line in lines[summary_start:footer_idx]:
        if not line:
            continue
        m = _XPASS_SUMMARY_RE.match(line)
        if m:
            key = _normalize_pytest_node_key(m.group(1))
            reason = (m.group(2) or "").strip() or None
            observed[key] = reason

    if not observed:
        return items

    updated: List[TestItemResult] = []
    reclassified = 0
    for item in items:
        if item.status == TestItemStatus.PASSED and reclassified < expected_xpass_count:
            key = _normalize_pytest_node_key(item.nodeid)
            if key in observed:
                updated.append(
                    item.model_copy(
                        update={
                            "status": TestItemStatus.XPASS,
                            "message": observed[key] or item.message or "unexpected pass (non-strict xfail)",
                        }
                    )
                )
                reclassified += 1
                continue
        updated.append(item)
    return updated


def evaluate_pytest_outcome(
    *,
    effective_exit: int,
    items: List[TestItemResult],
    junit_state: str,
    timed_out: bool = False,
    cancelled: bool = False,
    provider_label: str = "Pytest",
) -> Tuple[RunStatus, Dict[str, int], Optional[str]]:
    """Single centralized pytest verdict evaluator shared identically by Native and ULVO paths.

    Invariants:
    - Raw exit_code, individual test items, and skip/xfail reasons are never mutated or hidden.
    - ONLY `effective_exit == 0` with valid JUnit XML, `passed > 0`, `failed == 0`, and
      `errors == 0` produces `RunStatus.PASSED`.
    - `passed == 0` with `skipped > 0` or `xfailed > 0` (even when `effective_exit == 0`)
      produces `RunStatus.INCONCLUSIVE` (non-green), distinct from `NO_TESTS`, `FAILED`,
      `ERROR`, and `BLOCKED`.
    """
    passed = sum(1 for i in items if i.status == TestItemStatus.PASSED)
    failed = sum(1 for i in items if i.status == TestItemStatus.FAILED)
    errors = sum(1 for i in items if i.status == TestItemStatus.ERROR)
    skipped = sum(1 for i in items if i.status == TestItemStatus.SKIPPED)
    xfailed = sum(1 for i in items if i.status == TestItemStatus.XFAILED)
    xpassed = sum(1 for i in items if i.status == TestItemStatus.XPASS)
    total = len(items)

    counts = {
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "xfailed": xfailed,
        "xpassed": xpassed,
    }

    if cancelled:
        return (
            RunStatus.ERROR,
            counts,
            f"{provider_label} execution was cancelled before completion.",
        )
    if timed_out:
        return (
            RunStatus.ERROR,
            counts,
            f"{provider_label} execution timed out.",
        )
    if effective_exit == 5:
        return (
            RunStatus.NO_TESTS,
            counts,
            "Pytest collected no tests (raw exit code 5).",
        )
    if effective_exit in (2, 3, 4):
        reason_map = {
            2: "Pytest interrupted or collection/import error (raw exit code 2).",
            3: "Pytest internal runner error (raw exit code 3).",
            4: "Pytest CLI usage or configuration error (raw exit code 4).",
        }
        suffix = (
            f" JUnit XML is {junit_state}."
            if junit_state in ("missing", "malformed")
            else ""
        )
        return (RunStatus.ERROR, counts, f"{reason_map[effective_exit]}{suffix}")

    if junit_state in ("missing", "malformed"):
        return (
            RunStatus.ERROR,
            counts,
            f"Evidence error: JUnit XML is {junit_state} (raw exit code {effective_exit}).",
        )

    if errors > 0:
        return (
            RunStatus.ERROR,
            counts,
            f"Test execution encountered {errors} error(s) (raw exit code {effective_exit}).",
        )

    if failed > 0 or effective_exit == 1:
        note = (
            None
            if failed > 0
            else "Pytest exited with code 1 without individual JUnit failure entries."
        )
        return (RunStatus.FAILED, counts, note)

    if effective_exit != 0:
        return (
            RunStatus.ERROR,
            counts,
            f"Unexpected pytest exit code {effective_exit}.",
        )

    # effective_exit == 0, failed == 0, errors == 0, valid JUnit XML
    if total == 0:
        return (
            RunStatus.NO_TESTS,
            counts,
            "No test cases were recorded in JUnit XML (raw exit code 0).",
        )

    if passed == 0 and xpassed == 0:
        parts = []
        if skipped > 0:
            parts.append(f"{skipped} skipped")
        if xfailed > 0:
            parts.append(f"{xfailed} xfailed")
        detail = ", ".join(parts) if parts else "0 executed"
        return (
            RunStatus.INCONCLUSIVE,
            counts,
            f"Inconclusive: 0 passed ({detail}; raw pytest exit code 0). No positive verification occurred.",
        )

    note: Optional[str] = None
    if skipped > 0 or xfailed > 0 or xpassed > 0:
        caveats = []
        if skipped > 0:
            caveats.append(f"{skipped} skipped")
        if xfailed > 0:
            caveats.append(f"{xfailed} xfailed")
        if xpassed > 0:
            caveats.append(f"{xpassed} xpassed")
        note = f"Passed with caveats: {passed} passed, {', '.join(caveats)} (raw exit code 0)."
    return (RunStatus.PASSED, counts, note)


def parse_junit_xml(xml_path: Path) -> List[TestItemResult]:
    """Parse pytest JUnit XML artifact into normalized TestItemResult items."""
    items, _ = parse_junit_xml_with_status(xml_path)
    return items


class UlvoPytestAdapter:
    """Fixed pytest runner adapter executing via NativeExecutionProvider or UlvoExecutionProvider."""

    adapter_name = "pytest"

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        execution_mode: str = "ulvo",
        python_executable: Optional[str] = None,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin or shutil.which("ulvo")
        self.execution_mode = execution_mode
        self.python_executable = python_executable

    def execute(
        self,
        project_root: Path,
        suite: ProjectSuite,
        definition: TestDefinition,
        run_id: Optional[UUID] = None,
    ) -> TestRun:
        run_uuid = run_id or uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        resolved_root = project_root.resolve()

        def _blocked(reason: str, runtime_id: Optional[RuntimeIdentity] = None) -> TestRun:
            finished_at = datetime.now()
            return TestRun(
                id=run_uuid,
                project_id=suite.project_id,
                suite_id=suite.id,
                definition_id=definition.id,
                status=RunStatus.BLOCKED,
                exit_code=None,
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                runtime_identity=runtime_id or RuntimeIdentity(working_dir=str(resolved_root)),
                notes=reason,
            )

        if not suite.approved:
            return _blocked("Suite is not approved for execution.")

        if definition.adapter != self.adapter_name:
            return _blocked(
                f"Unsupported adapter '{definition.adapter}'; expected '{self.adapter_name}'."
            )

        # Validate target_path stays strictly inside the approved project root
        target_candidate = (resolved_root / suite.target_path).resolve()
        if not target_candidate.is_relative_to(resolved_root):
            return _blocked(
                f"Suite target '{suite.target_path}' escapes approved project root."
            )
        if not target_candidate.exists():
            return _blocked(f"Suite target does not exist: {suite.target_path}")

        from .providers import (
            NativeExecutionProvider,
            ProviderUnavailableError,
            select_execution_provider,
        )

        try:
            provider, selection = select_execution_provider(
                mode=self.execution_mode,
                project_root=resolved_root,
                ulvo_bin=self.ulvo_bin,
                python_executable=self.python_executable,
                require_ulvo_manifest=True,
            )
        except ProviderUnavailableError as exc:
            return _blocked(str(exc))

        if isinstance(provider, NativeExecutionProvider):
            return self._execute_native(
                provider=provider,
                selection=selection,
                resolved_root=resolved_root,
                suite=suite,
                definition=definition,
                run_uuid=run_uuid,
                started_at=started_at,
                t0=t0,
            )

        # Verify ULVO CLI and project connector exist (never fall back to system Python in ULVO mode)
        if not self.ulvo_bin:
            return _blocked("ULVO executable not found on PATH; refusing system Python fallback.")

        manifest_path = resolved_root / ".ulvo" / "manifest.toml"
        if not manifest_path.exists():
            return _blocked(
                f"Missing ULVO connector '{manifest_path}'; refusing system Python fallback."
            )

        ulvo_version = self._get_ulvo_version()
        resolve_info = self._run_ulvo_json(["project", "resolve", str(resolved_root), "--json"])
        if resolve_info is None:
            return _blocked("ULVO failed to resolve project environment.")

        # Prepare UTAVO-owned evidence directory outside the target repository
        evidence_dir = self.evidence_root / str(run_uuid)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        junit_xml_path = evidence_dir / "junit.xml"
        if junit_xml_path.exists():
            junit_xml_path.unlink()
        stdout_path = evidence_dir / "stdout.log"
        stderr_path = evidence_dir / "stderr.log"
        ulvo_meta_path = evidence_dir / "ulvo_meta.json"

        from .ulvo_runner import ulvo_keep_env_flags

        # Fixed argument vector — no shell interpolation
        cmd = [
            self.ulvo_bin,
            "run",
            *ulvo_keep_env_flags(resolved_root),
            "--json",
            str(resolved_root),
            "python",
            "-m",
            "pytest",
            suite.target_path,
            f"--junitxml={junit_xml_path}",
            "-v",
            "-rX",
            "--tb=short",
        ]

        from ..models.policy import ExecutionPolicy
        from .process_control import run_bounded_command

        pol = ExecutionPolicy(
            timeout_seconds=300.0,
            max_stdout_bytes=4 * 1024 * 1024,
            max_stderr_bytes=2 * 1024 * 1024,
            allowed_working_dir=str(resolved_root),
            enforce_process_tree_cleanup=True,
        )
        bres = run_bounded_command(cmd, cwd=resolved_root, policy=pol)

        runner_stdout, ulvo_envelope = parse_ulvo_mixed_stdout(bres.stdout)
        stderr_text = bres.stderr

        # Query post-run ULVO status for materialized python executable & spec hash
        status_info = self._run_ulvo_json(["project", "status", str(resolved_root), "--json"]) or {}

        stdout_path.write_text(runner_stdout, encoding="utf-8")
        stderr_path.write_text(stderr_text, encoding="utf-8")
        ulvo_meta: Dict[str, Any] = {
            "ulvo_version": ulvo_version,
            "resolve": resolve_info,
            "status": status_info,
            "run_envelope": ulvo_envelope,
            "process_exit_code": bres.exit_code,
            "timed_out": bres.timed_out,
            "stdout_truncated": bres.stdout_truncated,
            "stderr_truncated": bres.stderr_truncated,
            "process_tree_cleanup_mechanism": bres.process_tree_cleanup_mechanism,
        }
        ulvo_meta_path.write_text(json.dumps(ulvo_meta, indent=2), encoding="utf-8")

        # Fail closed on exit code / timeout: never let a stdout-parsed envelope mask a non-zero OS exit code
        env_exit = (
            int(ulvo_envelope["exit_code"])
            if ulvo_envelope and isinstance(ulvo_envelope.get("exit_code"), int)
            else None
        )
        if bres.timed_out:
            effective_exit = -1
        elif bres.exit_code is not None and bres.exit_code != 0:
            effective_exit = bres.exit_code
        elif env_exit is not None:
            effective_exit = env_exit
        else:
            effective_exit = bres.exit_code if bres.exit_code is not None else -1

        items, junit_state = parse_junit_xml_with_status(junit_xml_path)
        items = reconcile_xpass_from_stdout(items, runner_stdout)
        if env_exit is not None and env_exit != bres.exit_code:
            ulvo_meta["exit_code_mismatch"] = {
                "process_exit_code": bres.exit_code,
                "envelope_exit_code": env_exit,
            }

        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=effective_exit,
            items=items,
            junit_state=junit_state,
            timed_out=bool(getattr(bres, "timed_out", False)),
            provider_label="ULVO pytest",
        )

        # Extract pytest version from runner banner if present
        runner_version = self._extract_pytest_version(runner_stdout)
        runtime_identity = RuntimeIdentity(
            ulvo_version=ulvo_version,
            environment_id=status_info.get("environment_id"),
            environment_path=status_info.get("environment_path")
            or resolve_info.get("environment_target_path"),
            python_executable=status_info.get("python_executable")
            or resolve_info.get("runtime_resolved"),
            python_version=status_info.get("python_version"),
            specification_hash=status_info.get("specification_hash")
            or resolve_info.get("specification_hash"),
            runner_name="pytest",
            runner_version=runner_version,
            working_dir=str(resolved_root),
        )

        finished_at = datetime.now()
        return TestRun(
            id=run_uuid,
            project_id=suite.project_id,
            suite_id=suite.id,
            definition_id=definition.id,
            status=status,
            exit_code=effective_exit,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            total=counts["total"],
            passed=counts["passed"],
            failed=counts["failed"],
            errors=counts["errors"],
            skipped=counts["skipped"],
            xfailed=counts["xfailed"],
            xpassed=counts["xpassed"],
            runtime_identity=runtime_identity,
            items=items,
            evidence_dir=str(evidence_dir),
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            junit_xml_path=str(junit_xml_path) if junit_xml_path.exists() else None,
            ulvo_meta=ulvo_meta,
            notes=notes,
        )

    def _execute_native(
        self,
        *,
        provider: Any,
        selection: Any,
        resolved_root: Path,
        suite: ProjectSuite,
        definition: TestDefinition,
        run_uuid: UUID,
        started_at: datetime,
        t0: float,
    ) -> TestRun:
        evidence_dir = self.evidence_root / str(run_uuid)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        junit_xml_path = evidence_dir / "junit.xml"
        if junit_xml_path.exists():
            junit_xml_path.unlink()
        stdout_path = evidence_dir / "stdout.log"
        stderr_path = evidence_dir / "stderr.log"
        meta_path = evidence_dir / "provider_meta.json"

        py_exe, ownership = provider.resolve_python_executable(resolved_root)
        cmd = [
            py_exe,
            "-m",
            "pytest",
            suite.target_path,
            f"--junitxml={junit_xml_path}",
            "-v",
            "-rX",
            "--tb=short",
        ]
        res = provider.execute(
            cmd,
            cwd=resolved_root,
            project_root=resolved_root,
            timeout_seconds=300.0,
            evidence_dir=evidence_dir,
            explicit_authorization=bool(suite.approved),
        )
        stdout_path.write_text(res.stdout, encoding="utf-8")
        stderr_path.write_text(res.stderr, encoding="utf-8")
        provider_meta: Dict[str, Any] = {
            "provider": "native",
            "selection": selection.model_dump(mode="json"),
            "native_receipt": res.native_receipt.model_dump(mode="json") if res.native_receipt else None,
            "process_exit_code": res.exit_code,
            "timed_out": res.timed_out,
            "stdout_truncated": res.stdout_truncated,
            "stderr_truncated": res.stderr_truncated,
            "cleanup_verdict": res.cleanup_verdict,
        }
        meta_path.write_text(json.dumps(provider_meta, indent=2), encoding="utf-8")

        effective_exit = -1 if res.timed_out else (res.exit_code if res.exit_code is not None else -1)
        items, junit_state = parse_junit_xml_with_status(junit_xml_path)
        items = reconcile_xpass_from_stdout(items, res.stdout)
        status, counts, notes = evaluate_pytest_outcome(
            effective_exit=effective_exit,
            items=items,
            junit_state=junit_state,
            timed_out=res.timed_out,
            provider_label="Native pytest",
        )

        runner_version = self._extract_pytest_version(res.stdout)
        runtime_identity = RuntimeIdentity(
            provider="native",
            environment_ownership=ownership,
            ulvo_version=None,
            environment_id=f"native:{ownership}",
            environment_path=str(Path(py_exe).parent),
            python_executable=py_exe,
            python_version=res.runtime_identity.python_version if res.runtime_identity else None,
            runner_name="pytest",
            runner_version=runner_version,
            working_dir=str(resolved_root),
        )
        finished_at = datetime.now()
        return TestRun(
            id=run_uuid,
            project_id=suite.project_id,
            suite_id=suite.id,
            definition_id=definition.id,
            status=status,
            exit_code=effective_exit,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            total=counts["total"],
            passed=counts["passed"],
            failed=counts["failed"],
            errors=counts["errors"],
            skipped=counts["skipped"],
            xfailed=counts["xfailed"],
            xpassed=counts["xpassed"],
            runtime_identity=runtime_identity,
            items=items,
            evidence_dir=str(evidence_dir),
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            junit_xml_path=str(junit_xml_path) if junit_xml_path.exists() else None,
            ulvo_meta=provider_meta,
            notes=notes,
        )

    def _get_ulvo_version(self) -> Optional[str]:
        if not self.ulvo_bin:
            return None
        proc = subprocess.run(
            [self.ulvo_bin, "--version"],
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip() if proc.returncode == 0 else None

    def _run_ulvo_json(self, args: List[str]) -> Optional[Dict[str, Any]]:
        if not self.ulvo_bin:
            return None
        proc = subprocess.run(
            [self.ulvo_bin, *args],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return None
        try:
            data = json.loads(proc.stdout)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    @staticmethod
    def _extract_pytest_version(stdout: str) -> Optional[str]:
        match = re.search(r"pytest-([0-9]+\.[0-9]+(?:\.[0-9]+)?)", stdout)
        return match.group(1) if match else None
