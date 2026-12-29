"""Independent assertion engine for UTAVO Dogfood Engine."""

from __future__ import annotations

import hashlib
import json
import os
import re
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
from .visual_obs import analyze_screenshot, match_template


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


_MISSING = object()
_JSON_PATH_TOKEN_RE = re.compile(r"([^[.\]]+)|\[(\d+)\]")


def _json_path_get(data: Any, path_expr: str) -> Any:
    """Strictly resolve dot/bracket JSONPath expressions; returns _MISSING if absent or mismatched."""
    if data is None:
        return _MISSING
    expr = (path_expr or "").strip()
    if not expr:
        return data
    # Reject malformed bracket expressions (e.g., negative, non-numeric, unclosed)
    stripped = _JSON_PATH_TOKEN_RE.sub("", expr).replace(".", "")
    if stripped:
        return _MISSING
    cur = data
    for m in _JSON_PATH_TOKEN_RE.finditer(expr):
        key, idx = m.group(1), m.group(2)
        if key is not None:
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return _MISSING
        else:
            if isinstance(cur, list):
                i = int(idx)
                if 0 <= i < len(cur):
                    cur = cur[i]
                else:
                    return _MISSING
            else:
                return _MISSING
    return cur


def _step_by_id(steps: List[StepResult], step_id: Optional[str]) -> Optional[StepResult]:
    if not step_id:
        return steps[-1] if steps else None
    for s in reversed(steps):
        if s.step_id == step_id:
            return s
    return None


POST_CLEANUP_ASSERTION_TYPES = frozenset({
    "no_residual_owned_session",
    "no_unexpected_child_process",
})


def evaluate_assertion(
    assertion: DogfoodAssertion,
    *,
    scenario: DogfoodScenario,
    provider: DogfoodInteractionProvider,
    step_results: List[StepResult],
    variables: Dict[str, str],
    disposable_dir: Path,
    before_snapshots: Dict[str, Any],
    cleanup_receipt: Optional[Any] = None,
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
            st_ref = _step_by_id(step_results, assertion.target or params.get("step_id")) if (assertion.target or params.get("step_id")) else None
            obs = (st_ref.observation if st_ref and isinstance(st_ref.observation, dict) else None) or provider.observe()
            controls = list(obs.get("controls") or [])
            if not controls and isinstance(obs.get("control"), dict) and obs["control"]:
                controls = [obs["control"]]
            sel = assertion.selector
            matched = []
            for c in controls:
                cname = str(c.get("name", ""))
                ctype = str(c.get("control_type") or c.get("role") or "")
                caid = str(c.get("automation_id", ""))
                if sel:
                    if sel.automation_id and caid != sel.automation_id:
                        continue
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
            excl = params.get("exclude_prompt_text")
            excl_list = [excl] if isinstance(excl, str) and excl else (list(excl) if isinstance(excl, list) else [])
            filtered_text = obs_text
            for ex in excl_list:
                ex_s = expand_placeholders(str(ex), variables).strip()
                if ex_s:
                    filtered_text = re.sub(re.escape(ex_s), "", filtered_text, flags=re.IGNORECASE)
            needle = str(expected or "")
            found = needle in filtered_text
            ok = found if atype == "visible_text_contains" else (not found)
            return _mk(
                ok,
                {"found": found, "observation_source": "uia_or_stdout_visible_text", "excluded_prompt_fragments": excl_list, "sample": filtered_text[:300]},
                f"{atype}({needle!r}) -> found={found}",
            )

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
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            fp_raw = params.get("file_path") or (assertion.target if (assertion.target and st is None) else None)
            if fp_raw:
                fp = Path(expand_placeholders(str(fp_raw), variables))
                if fp.is_file():
                    data = json.loads(fp.read_text(encoding="utf-8-sig"))
            elif st is not None:
                data = st.observation.get("parsed_json") if "parsed_json" in st.observation else st.observation
            field_path = str(params.get("field", ""))
            actual = _json_path_get(data, field_path) if field_path else (data if data is not None else _MISSING)
            if actual is _MISSING:
                return _mk(False, None, f"{field_path or '$'} is missing (cannot satisfy assertion)")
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

        if atype == "screenshot_valid":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            fp = Path(str(st.observation.get("file_path", ""))) if (st and isinstance(st.observation, dict)) else None
            if fp is None or not fp.is_file():
                return _mk(False, None, "Mandatory screenshot file is missing")
            analysis = analyze_screenshot(fp)
            ok = bool(analysis.get("valid", False))
            return _mk(ok, {"width": analysis.get("width"), "height": analysis.get("height"), "pixel_std": analysis.get("pixel_std")}, f"screenshot_valid={ok}")

        if atype in {"visual_changed", "visual_unchanged"}:
            shots = provider._last_observation.get("screenshots") or {}
            before_id = params.get("before_step")
            after_id = params.get("after_step") or assertion.target
            p_before = Path(shots[before_id]) if before_id and before_id in shots else None
            p_after = Path(shots[after_id]) if after_id and after_id in shots else None
            if p_before is None or p_after is None or not p_before.is_file() or not p_after.is_file():
                return _mk(False, None, f"{atype} requires valid before_step and after_step screenshots")
            analysis = analyze_screenshot(p_after, prev_image_path=p_before)
            diff_info = analysis.get("diff") or {}
            changed = bool(diff_info.get("visual_changed", False))
            min_frac = float(params.get("min_changed_fraction", 0.0005))
            frac = float(diff_info.get("changed_fraction", 0.0))
            if atype == "visual_changed":
                ok = bool(analysis.get("valid")) and (frac >= min_frac)
            else:
                ok = bool(analysis.get("valid")) and (not changed or frac < min_frac)
            return _mk(ok, diff_info, f"{atype}={ok} (changed_fraction={frac})")

        if atype == "template_matches":
            shots = provider._last_observation.get("screenshots") or {}
            step_id = assertion.target or params.get("step_id")
            p_shot = Path(shots[step_id]) if step_id and step_id in shots else None
            tpl = Path(expand_placeholders(str(params.get("template_path", "")), variables))
            if p_shot is None or not p_shot.is_file() or not tpl.is_file():
                return _mk(False, None, "template_matches requires valid screenshot and template_path")
            res = match_template(p_shot, tpl, threshold=float(params.get("threshold", 0.85)))
            ok = bool(res.get("matched", False))
            return _mk(ok, res, f"template_matches={ok} (score={res.get('score')})")

        if atype in {"ocr_text_contains", "ocr_text_not_contains"}:
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs_txt = ""
            if st and isinstance(st.observation, dict) and st.observation.get("observed_text") is not None:
                obs_txt = str(st.observation.get("observed_text", ""))
            else:
                raw_ocr = provider._last_observation.get("ocr_text")
                if isinstance(raw_ocr, dict):
                    obs_txt = str(raw_ocr.get("text", ""))
                elif isinstance(raw_ocr, str):
                    obs_txt = raw_ocr
            if not obs_txt.strip():
                return _mk(False, "", f"{atype}: no OCR text observed (missing observe_text evidence)")
            excl = params.get("exclude_prompt_text")
            excl_list = [excl] if isinstance(excl, str) and excl else (list(excl) if isinstance(excl, list) else [])
            filtered_obs = obs_txt
            for ex in excl_list:
                ex_s = expand_placeholders(str(ex), variables).strip()
                if ex_s:
                    filtered_obs = re.sub(re.escape(ex_s), "", filtered_obs, flags=re.IGNORECASE)
            needle = str(expected or "")
            ignore_case = bool(params.get("ignore_case", True))
            ignore_underscores = bool(params.get("ignore_underscores", True))
            hay = filtered_obs
            nd = needle
            if ignore_case:
                hay = hay.lower()
                nd = nd.lower()
            if ignore_underscores:
                hay = " ".join(hay.replace("_", " ").split())
                nd = " ".join(nd.replace("_", " ").split())
            found = (nd in hay) or (needle in filtered_obs)
            ok = found if atype == "ocr_text_contains" else (not found)
            return _mk(ok, filtered_obs[:500], f"{atype}({needle!r})={ok}")

        if atype in {"clipboard_equals", "clipboard_contains"}:
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            clip = ""
            if st and isinstance(st.observation, dict) and st.observation.get("text") is not None:
                clip = str(st.observation.get("text", ""))
            else:
                clip = str(provider._last_observation.get("clipboard_text", ""))
            exp_s = str(expected or "")
            ok = (clip.strip() == exp_s.strip()) if atype == "clipboard_equals" else (exp_s in clip)
            return _mk(ok, clip[:300], f"{atype}={ok}")

        if atype == "window_bounds_changed":
            st = _step_by_id(step_results, assertion.target or params.get("step_id"))
            before_b = (st.observation.get("before_bounds") if st and isinstance(st.observation, dict) else None) or provider._last_observation.get("before_window_bounds")
            after_b = (st.observation.get("bounds") if st and isinstance(st.observation, dict) else None) or provider._last_observation.get("window_bounds")
            if not before_b or not after_b:
                return _mk(False, None, "window_bounds_changed requires before and after window bounds")
            ok = (before_b.get("width") != after_b.get("width")) or (before_b.get("height") != after_b.get("height"))
            return _mk(ok, {"before": before_b, "after": after_b}, f"window_bounds_changed={ok}")

        if atype == "process_tree_healthy":
            pid = int(params.get("pid") or (provider._binding.pid if provider._binding else 0))
            alive = (get_windows_process_creation_time(pid) is not None) if (os.name == "nt" and pid > 0) else False
            children = provider._last_observation.get("child_pids") or []
            min_c = int(params.get("min_children", 0))
            ok = alive and (len(children) >= min_c)
            return _mk(ok, {"pid": pid, "alive": alive, "child_pids": children}, f"process_tree_healthy={ok}")

        if atype in {"no_unexpected_child_process", "no_residual_owned_session"}:
            live_handles = [h.pid for h in provider._managed_handles if h.poll() is None]
            receipt_residual: List[int] = []
            receipt_unverified: List[int] = []
            receipt_state: Optional[str] = None
            if cleanup_receipt is not None:
                receipt_residual = list(getattr(cleanup_receipt, "residual_pids", []) or [])
                receipt_unverified = list(getattr(cleanup_receipt, "unverified_pids", []) or [])
                cs = getattr(cleanup_receipt, "cleanup_state", None)
                receipt_state = cs.value if hasattr(cs, "value") else (str(cs) if cs else None)
            elif getattr(provider, "_last_cleanup_result", None):
                lcr = provider._last_cleanup_result or {}
                receipt_residual = list(lcr.get("residual_pids") or [])
                receipt_unverified = list(lcr.get("unverified_pids") or [])
                receipt_state = lcr.get("cleanup_state")
            residual = sorted(set(live_handles) | set(receipt_residual))
            state_ok = (receipt_state is None) or (receipt_state == "CLEANUP_CONFIRMED")
            ok = (len(residual) == 0) and (len(receipt_unverified) == 0) and state_ok
            msg = (
                f"residual_owned_pids={residual}, unverified_pids={receipt_unverified}, cleanup_state={receipt_state or 'pre_cleanup'}"
            )
            return _mk(
                ok,
                {
                    "residual_pids": residual,
                    "unverified_pids": receipt_unverified,
                    "cleanup_state": receipt_state,
                },
                msg,
            )

        if atype == "scrollback_lines_observed":
            step = _step_by_id(step_results, params.get("step_id"))
            obs = (step.observation if step else None) or provider.observe()
            observed_lines = obs.get("observed_lines") or []
            found_ids = set(obs.get("line_ids_found") or [])
            all_text = "\n".join(str(x) for x in observed_lines) + "\n" + str(obs.get("combined_ocr_text") or "")
            expected_list = assertion.expected if isinstance(assertion.expected, list) else (params.get("expected_lines") or [str(assertion.expected or "")])
            missing = [tok for tok in expected_list if tok and tok not in found_ids and tok not in all_text]
            require_scroll_change = bool(params.get("require_scroll_change", False))
            scroll_ok = True
            if require_scroll_change and not obs.get("scroll_up_changed_view", False):
                scroll_ok = False
            ok = len(missing) == 0 and scroll_ok
            msg = (
                f"All {len(expected_list)} expected scrollback line identifiers observed"
                if ok
                else f"Scrollback observation incomplete: missing={missing}, scroll_up_changed_view={obs.get('scroll_up_changed_view')}"
            )
            return _mk(
                ok,
                {"found_count": len(expected_list) - len(missing), "missing": missing, "scroll_up_changed_view": obs.get("scroll_up_changed_view")},
                msg,
                ev={"observation_boundary": obs.get("observation_boundary", "visible_region_scroll_reconstruction")},
            )

        if atype == "overlay_window_present":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            topo = (step.observation if step and isinstance(step.observation, dict) and "overlay_windows" in step.observation else None) or provider._last_observation.get("window_topology") or {}
            overlays = topo.get("overlay_windows") or []
            title_sub = str(params.get("title_contains", assertion.expected or ""))
            req_noact = bool(params.get("require_noactivate", False))
            req_top = bool(params.get("require_topmost", False))
            req_trans = bool(params.get("require_transparent", False))
            matched = []
            for w in overlays:
                if w.get("cloaked"):
                    continue
                if title_sub and title_sub.lower() not in str(w.get("title", "")).lower():
                    continue
                flags = set(w.get("ex_style_flags") or [])
                if req_noact and "WS_EX_NOACTIVATE" not in flags:
                    continue
                if req_top and "WS_EX_TOPMOST" not in flags:
                    continue
                if req_trans and "WS_EX_TRANSPARENT" not in flags:
                    continue
                matched.append(w)
            ok = len(matched) > 0
            return _mk(ok, {"matched_count": len(matched), "matched": matched}, f"overlay_window_present={ok} (matched={len(matched)})")

        if atype == "focus_preserved":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            topo = (step.observation if step and isinstance(step.observation, dict) and "foreground_hwnd" in step.observation else None) or provider._last_observation.get("window_topology") or {}
            fg_owned = bool(topo.get("foreground_owned_by_target", False))
            fg_title = str(topo.get("foreground_title", ""))
            forbid_title = str(params.get("forbid_foreground_title_contains", ""))
            want_title = str(params.get("expected_foreground_title_contains", assertion.expected or ""))
            ok = fg_owned
            if forbid_title and forbid_title.lower() in fg_title.lower():
                ok = False
            if want_title and want_title.lower() not in fg_title.lower():
                ok = False
            return _mk(ok, {"foreground_owned_by_target": fg_owned, "foreground_title": fg_title, "foreground_pid": topo.get("foreground_pid")}, f"focus_preserved={ok} (fg_title={fg_title!r})")

        if atype == "window_topology_matches":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            topo = (step.observation if step and isinstance(step.observation, dict) and "target_windows" in step.observation else None) or provider._last_observation.get("window_topology") or {}
            tw = [w for w in (topo.get("target_windows") or []) if not w.get("cloaked")]
            min_w = int(params.get("min_target_windows", 1))
            max_w = params.get("max_target_windows")
            req_dpi = bool(params.get("require_dpi_positive", True))
            forbid_fg = bool(params.get("forbid_foreign_foreground", False))
            ok = len(tw) >= min_w
            if max_w is not None and len(tw) > int(max_w):
                ok = False
            if req_dpi and any(float(w.get("dpi_scale", 0)) <= 0 for w in tw):
                ok = False
            if forbid_fg and bool(topo.get("foreign_foreground", False)):
                ok = False
            return _mk(ok, {"target_window_count": len(tw), "foreign_foreground": topo.get("foreign_foreground")}, f"window_topology_matches={ok} (count={len(tw)})")

        if atype == "pointer_in_region":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs = (step.observation if step and isinstance(step.observation, dict) else None) or provider._last_observation.get("pointer") or {}
            prov = obs.get("pointer_provenance") if isinstance(obs.get("pointer_provenance"), dict) else obs
            pos = prov.get("after_pointer_pos") or obs.get("pointer_pos") or {}
            x, y = pos.get("x"), pos.get("y")
            if x is None or y is None:
                return _mk(False, pos, "No pointer position recorded")
            ct = prov.get("coordinate_transform") or {}
            reg = params.get("region") or ct.get("window_rect") or (obs.get("target_geometry") or {}).get("window_rect") or {}
            tol = int(params.get("tolerance_px", 4))
            if all(k in reg for k in ("left", "top", "right", "bottom")):
                ok = (int(reg["left"]) - tol <= int(x) <= int(reg["right"]) + tol) and (int(reg["top"]) - tol <= int(y) <= int(reg["bottom"]) + tol)
            elif "expected_x" in params and "expected_y" in params:
                ok = abs(int(x) - int(params["expected_x"])) <= tol and abs(int(y) - int(params["expected_y"])) <= tol
            else:
                ok = False
            return _mk(ok, {"pointer_pos": pos, "region": reg}, f"pointer_in_region={ok} (pos={pos})")

        if atype == "pointer_origin_matches":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs = (step.observation if step and isinstance(step.observation, dict) else None) or provider._last_observation.get("pointer") or {}
            prov = obs.get("pointer_provenance") if isinstance(obs.get("pointer_provenance"), dict) else obs
            actual_origin = str(prov.get("input_origin") or "UNKNOWN_INPUT_ORIGIN")
            want_origin = str(assertion.expected or params.get("expected_origin") or "")
            ok = bool(want_origin) and actual_origin == want_origin
            return _mk(ok, {"input_origin": actual_origin, "expected": want_origin}, f"pointer_origin_matches={ok} (actual={actual_origin!r})")

        if atype == "no_stuck_input_state":
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs = (step.observation if step and isinstance(step.observation, dict) else None) or provider._last_observation.get("pointer") or {}
            prov = obs.get("pointer_provenance") if isinstance(obs.get("pointer_provenance"), dict) else obs
            hs = prov.get("held_state_after") or obs.get("held_state") or {}
            held_b = list(hs.get("held_buttons") or [])
            held_k = list(hs.get("held_keys") or [])
            ok = bool(hs.get("clean", len(held_b) == 0 and len(held_k) == 0)) and len(held_b) == 0 and len(held_k) == 0
            return _mk(ok, {"held_buttons": held_b, "held_keys": held_k}, f"no_stuck_input_state={ok} (buttons={held_b}, keys={held_k})")

        if atype in {"scroll_position_changed", "drag_effect_observed", "hover_effect_observed"}:
            step = _step_by_id(step_results, assertion.target or params.get("step_id"))
            obs = (step.observation if step and isinstance(step.observation, dict) else None) or {}
            prov = obs.get("pointer_provenance") if isinstance(obs.get("pointer_provenance"), dict) else {}
            if not step or step.verdict != DogfoodVerdict.PASSED:
                return _mk(False, {"step_verdict": step.verdict.value if step else None}, f"{atype}=False (pointer step did not pass)")
            # Require independent observable effect (visual change, json/file state, or explicit state delta); movement alone is never sufficient
            vis_changed = prov.get("visual_changed")
            state_file = expand_placeholders(str(params.get("state_json_path", "")), variables)
            field_path = str(params.get("field", ""))
            effect_ok = False
            actual_val = None
            if state_file and Path(state_file).is_file():
                try:
                    data = json.loads(Path(state_file).read_text(encoding="utf-8-sig"))
                    actual_val = _json_path_get(data, field_path) if field_path else data
                    if "expected" in params:
                        effect_ok = (actual_val == params.get("expected"))
                    elif "not_equals" in params:
                        effect_ok = (actual_val != params.get("not_equals"))
                    elif "min_value" in params:
                        effect_ok = float(actual_val) >= float(params["min_value"])
                    else:
                        effect_ok = bool(actual_val)
                except Exception as exc:
                    return _mk(False, {"error": str(exc)}, f"{atype}=False (state file error: {exc})")
            elif vis_changed is True:
                effect_ok = True
                actual_val = {"visual_changed": True}
            else:
                effect_ok = False
                actual_val = {"visual_changed": vis_changed, "note": "No independent effect observed (movement alone is insufficient)"}
            return _mk(effect_ok, actual_val, f"{atype}={effect_ok} (actual={actual_val!r})")

        return _mk(False, None, f"Unsupported assertion type '{atype}'", verdict=DogfoodVerdict.BLOCKED)
    except Exception as exc:
        return _mk(False, None, f"Assertion evaluation error: {exc}", verdict=DogfoodVerdict.ERROR)
