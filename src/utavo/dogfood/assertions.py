"""Independent assertion engine for UTAVO Dogfood Engine."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..execution.process_control import run_bounded_command
from ..models.policy import ExecutionPolicy
from .models import (
    AssertionResult,
    DogfoodAssertion,
    DogfoodScenario,
    DogfoodVerdict,
    StepResult,
)
from .provider_base import DogfoodInteractionProvider, expand_placeholders
from .safety import get_windows_process_creation_time, sha256_file


def snapshot_directory(path: Path) -> Dict[str, str]:
    """Compute a deterministic relative-path -> sha256 snapshot of a directory."""
    out: Dict[str, str] = {}
    if not path.exists():
        return out
    for p in sorted(path.rglob("*")):
        if p.is_file():
            try:
                out[p.relative_to(path).as_posix()] = sha256_file(p) or ""
            except OSError:
                pass
    return out


def _json_path_get(data: Any, path_expr: str) -> Any:
    cur = data
    for part in path_expr.split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except Exception:
                return None
        else:
            return None
    return cur


def _step_by_id(steps: List[StepResult], step_id: Optional[str]) -> Optional[StepResult]:
    if not step_id:
        return steps[-1] if steps else None
    for s in reversed(steps):
        if s.step_id == step_id:
            return s
    return None


def evaluate_assertion(
    assertion: DogfoodAssertion,
    *,
    scenario: DogfoodScenario,
    provider: DogfoodInteractionProvider,
    step_results: List[StepResult],
    variables: Dict[str, str],
    disposable_dir: Path,
    before_snapshots: Dict[str, Any],
) -> AssertionResult:
    t0 = time.monotonic()
    atype = assertion.type
    params = assertion.params or {}
    expected = assertion.expected
    if isinstance(expected, str):
        expected = expand_placeholders(expected, variables)

    def _mk(ok: bool, actual: Any, msg: str, verdict: Optional[DogfoodVerdict] = None, ev: Optional[Dict[str, Any]] = None) -> AssertionResult:
        v = verdict if verdict is not None else (DogfoodVerdict.PASSED if ok else DogfoodVerdict.FAILED)
        return AssertionResult(
            assertion_id=assertion.id, type=atype, channel=assertion.channel,
            meaningful=assertion.meaningful, verdict=v, expected=expected, actual=actual,
            message=msg, duration_ms=(time.monotonic() - t0) * 1000.0, evidence=ev or {},
        )

    try:
        if atype == "exit_code_equals":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            actual = st.exit_code if st else None
            ok = actual == expected
            return _mk(ok, actual, f"exit_code={actual}, expected={expected}")

        if atype == "process_exists":
            pid = int(params.get("pid") or (provider._binding.pid if provider._binding else 0))
            exists = (get_windows_process_creation_time(pid) is not None) if (os.name == "nt" and pid > 0) else False
            want = True if expected is None else bool(expected)
            return _mk(exists == want, exists, f"pid={pid} exists={exists}")

        if atype == "process_exited":
            pid = int(params.get("pid") or (provider._binding.pid if provider._binding else 0))
            exited = (get_windows_process_creation_time(pid) is None) if (os.name == "nt" and pid > 0) else True
            return _mk(exited, exited, f"pid={pid} exited={exited}")

        if atype == "window_exists":
            obs = provider.observe()
            title = str(obs.get("window_title") or "")
            hwnd = obs.get("window_hwnd")
            ok = bool(hwnd or title)
            if expected:
                ok = ok and (str(expected) in title)
            return _mk(ok, {"hwnd": hwnd, "title": title}, f"window_title={title!r}")

        if atype == "control_exists":
            obs = provider.observe()
            controls = obs.get("controls") or []
            sel = assertion.selector
            matched = []
            for c in controls:
                cname = str(c.get("name", ""))
                ctype = str(c.get("control_type") or c.get("role") or "")
                if sel:
                    if sel.name and cname != sel.name:
                        continue
                    if sel.text and sel.text not in cname:
                        continue
                    if sel.role and sel.role.lower() not in ctype.lower():
                        continue
                matched.append(c)
            return _mk(len(matched) > 0, len(matched), f"Matched {len(matched)} controls")

        if atype == "control_state_equals":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            ctrl = (st.observation.get("control") if st else None) or provider.observe().get("last_control") or {}
            field = str(params.get("field", "value"))
            actual = ctrl.get(field)
            return _mk(actual == expected, actual, f"control.{field}={actual!r}, expected={expected!r}")

        if atype in {"visible_text_contains", "visible_text_not_contains"}:
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs_text = ""
            if st:
                if isinstance(st.observation.get("visible_text"), dict):
                    obs_text = str(st.observation["visible_text"].get("text", ""))
                elif st.stdout:
                    obs_text = st.stdout
            if not obs_text:
                vt = provider.observe().get("visible_text")
                obs_text = str(vt.get("text", "")) if isinstance(vt, dict) else str(vt or "")
            needle = str(expected or "")
            found = needle in obs_text
            ok = found if atype == "visible_text_contains" else (not found)
            return _mk(ok, {"found": found, "sample": obs_text[:300]}, f"{atype}({needle!r}) -> found={found}")

        if atype in {"file_exists", "file_not_exists"}:
            p = Path(expand_placeholders(str(assertion.target or params.get("path", "")), variables))
            exists = p.exists()
            ok = exists if atype == "file_exists" else (not exists)
            return _mk(ok, exists, f"path={p} exists={exists}")

        if atype == "file_hash_equals":
            p = Path(expand_placeholders(str(assertion.target or params.get("path", "")), variables))
            actual = sha256_file(p)
            return _mk(actual is not None and actual.lower() == str(expected).lower(), actual, f"sha256={actual}")

        if atype == "file_unchanged":
            key = expand_placeholders(str(assertion.target or params.get("path", "")), variables)
            before_h = (before_snapshots.get("files") or {}).get(key)
            after_h = sha256_file(Path(key))
            ok = before_h is not None and before_h == after_h
            return _mk(ok, {"before": before_h, "after": after_h}, f"file_unchanged={ok}")

        if atype in {"directory_unchanged", "no_unauthorized_fs_changes"}:
            key = expand_placeholders(str(assertion.target or params.get("path", "")), variables)
            before_snap = (before_snapshots.get("dirs") or {}).get(key)
            after_snap = snapshot_directory(Path(key))
            ok = before_snap is not None and before_snap == after_snap
            diff_keys = sorted(set((before_snap or {}).keys()) ^ set(after_snap.keys())) if not ok else []
            return _mk(ok, {"changed_count": len(diff_keys), "sample_diffs": diff_keys[:10]}, f"directory_unchanged={ok}")

        if atype in {"json_field_equals", "persisted_state_equals"}:
            data = None
            if params.get("file_path"):
                fp = Path(expand_placeholders(str(params["file_path"]), variables))
                if fp.is_file():
                    data = json.loads(fp.read_text(encoding="utf-8-sig"))
            else:
                st = _step_by_id(step_results, assertion.target or params.get("step_id"))
                data = st.observation.get("parsed_json") if st else None
            field_path = str(params.get("field", ""))
            actual = _json_path_get(data, field_path) if field_path else data
            op = str(params.get("operator", "eq"))
            if op == "gte":
                ok = actual is not None and actual >= expected
            elif op == "gt":
                ok = actual is not None and actual > expected
            elif op == "contains":
                ok = actual is not None and (expected in actual)
            else:
                ok = actual == expected
            return _mk(ok, actual, f"{field_path or '$'} ({op}) actual={actual!r}, expected={expected!r}")

        if atype == "json_schema_matches":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            data = st.observation.get("parsed_json") if st else None
            req_keys = list(params.get("required_keys") or [])
            exp_type = (assertion.expected.get("type") if isinstance(assertion.expected, dict) else None) or params.get("type")
            if exp_type == "array":
                ok = isinstance(data, list)
                return _mk(ok, {"actual_type": type(data).__name__, "length": len(data) if isinstance(data, list) else None}, f"json_schema_matches(array)={ok}")
            ok = isinstance(data, dict) and all(k in data for k in req_keys)
            missing = [k for k in req_keys if not isinstance(data, dict) or k not in data]
            return _mk(ok, {"missing_keys": missing}, f"json_schema_matches={ok}")

        if atype == "database_record_exists":
            db_file = Path(expand_placeholders(str(assertion.target or params.get("db_path", "")), variables))
            sql = str(params.get("query", ""))
            sql_params = tuple(params.get("query_params") or ())
            if not db_file.is_file() or not sql.strip().lower().startswith("select "):
                return _mk(False, None, "database_record_exists requires existing db_path and SELECT query")
            con = sqlite3.connect(str(db_file))
            try:
                rows = con.execute(sql, sql_params).fetchall()
            finally:
                con.close()
            min_rows = int(params.get("min_rows", 1))
            ok = len(rows) >= min_rows
            return _mk(ok, len(rows), f"query returned {len(rows)} rows (min={min_rows})")

        if atype == "http_status_equals":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            actual = st.observation.get("status_code") if st else None
            return _mk(actual == int(expected), actual, f"http_status={actual}, expected={expected}")

        if atype == "target_version_equals":
            obs_text = ""
            if params.get("command"):
                cmd = [expand_placeholders(str(c), variables) for c in params["command"]]
                r = run_bounded_command(cmd, cwd=disposable_dir, policy=ExecutionPolicy(timeout_seconds=15.0))
                obs_text = str((r.stdout if hasattr(r, "stdout") else r.get("stdout")) or "")
            else:
                st = _step_by_id(step_results, assertion.target or params.get("step_id"))
                if st:
                    obs_text = st.stdout or str((st.observation.get("visible_text") or {}).get("text", "") if isinstance(st.observation.get("visible_text"), dict) else "")
            actual = obs_text.strip()
            ok = str(expected) in actual
            return _mk(ok, actual[:200], f"target_version contains {expected!r} -> {ok}")

        if atype in {"resource_count_equals", "resource_identity_matches", "cli_command_equals"}:
            cmd = [expand_placeholders(str(c), variables) for c in (params.get("command") or [])]
            if not cmd:
                return _mk(False, None, f"{atype} requires params.command for independent verification")
            env = dict(os.environ)
            for k, v in scenario.target.env.items():
                env[k] = expand_placeholders(str(v), variables)
            for k, v in (params.get("env") or {}).items():
                env[k] = expand_placeholders(str(v), variables)
            r = run_bounded_command(cmd, cwd=disposable_dir, policy=ExecutionPolicy(timeout_seconds=float(params.get("timeout_seconds", 30.0))), env=env)
            r_rc = r.exit_code if hasattr(r, "exit_code") else r_rc
            out = str((r.stdout if hasattr(r, "stdout") else r.get("stdout")) or "").strip()
            if atype == "cli_command_equals":
                mode = str(params.get("match", "contains"))
                ok = (r_rc == int(params.get("expected_exit_code", 0))) and (
                    (out == str(expected)) if mode == "exact" else (str(expected) in out)
                )
                return _mk(ok, {"exit_code": r_rc, "stdout": out[:300]}, f"cli_command_equals={ok}")
            parsed = json.loads(out) if out else None
            if atype == "resource_count_equals":
                field = params.get("field")
                items = _json_path_get(parsed, str(field)) if field else parsed
                cnt = len(items) if isinstance(items, list) else (int(items) if isinstance(items, int) else -1)
                op = str(params.get("operator", "eq"))
                ok = (cnt >= int(expected)) if op == "gte" else (cnt == int(expected))
                return _mk(ok, cnt, f"resource_count={cnt} ({op} {expected})")
            # resource_identity_matches
            text_repr = json.dumps(parsed, ensure_ascii=True)
            ok = str(expected) in text_repr
            return _mk(ok, ok, f"resource_identity {expected!r} in output -> {ok}")

        if atype in {"no_unexpected_child_process", "no_residual_owned_session"}:
            residual = [h.pid for h in provider._managed_handles if h.poll() is None]
            ok = len(residual) == 0
            return _mk(ok, residual, f"residual_owned_pids={residual}")

        return _mk(False, None, f"Unsupported assertion type '{atype}'", verdict=DogfoodVerdict.BLOCKED)
    except Exception as exc:
        return _mk(False, None, f"Assertion evaluation error: {exc}", verdict=DogfoodVerdict.ERROR)
