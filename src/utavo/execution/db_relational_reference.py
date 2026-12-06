"""Independent stdlib reference generator & evaluator for `database.relational_database` (Phase 7).

Key trust invariants:
- Pure Python standard library only (`random`, `json`) — zero DL numerical dependencies,
  zero target imports, zero production database access.
- Every case operates strictly on a bounded declarative sequence of disposable SQL session
  operations (`create_table`, `insert`, `select_all`, `update`, `delete`, `begin`, `commit`,
  `rollback`, `reconnect`) against a scratch database file path managed by UTAVO.
- UTAVO centrally computes the exact expected step outcomes (returned rows or expected
  constraint-error steps) and never sends expected outcomes to the target.
- Enforces complete mandatory case coverage, approved `plan.seed` authority, exact
  operation-sequence matching, safe non-object `bridge_error` handling, and ignores
  target self-reported verdicts (`passed`, `verdict`, `expected_results`).
"""

import random
from typing import Any, Dict, List, Optional, Tuple

from .dl_numerical_reference import DEFAULT_SEED, PROTOCOL_VERSION, parse_protocol_response


def generate_db_reference_cases(check_kind: str, seed: int = DEFAULT_SEED) -> List[Dict[str, Any]]:
    """Deterministically generate centrally controlled disposable relational DB test cases."""
    rng = random.Random(f"{seed}:{check_kind}")
    seeded_val = rng.randint(100, 999)
    seeded_name = f"item_{rng.randint(10, 99)}"

    if check_kind == "db.relational.schema_and_insert":
        return [
            {
                "case_id": "db-insert-known-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "items", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "items", "row": {"id": 1, "name": "alpha", "val": 10}},
                    {"op": "insert", "table": "items", "row": {"id": 2, "name": "beta", "val": 20}},
                    {"op": "select_all", "table": "items", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[1, "alpha", 10], [2, "beta", 20]]},
                ],
            },
            {
                "case_id": "db-insert-seeded-002",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "items", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "items", "row": {"id": 5, "name": seeded_name, "val": seeded_val}},
                    {"op": "select_all", "table": "items", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[5, seeded_name, seeded_val]]},
                ],
            },
        ]

    if check_kind == "db.relational.update_and_delete":
        return [
            {
                "case_id": "db-upd-del-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "items", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "items", "row": {"id": 1, "name": "alpha", "val": 10}},
                    {"op": "insert", "table": "items", "row": {"id": 2, "name": "beta", "val": 20}},
                    {"op": "insert", "table": "items", "row": {"id": 3, "name": "gamma", "val": 30}},
                    {"op": "update", "table": "items", "where_id": 2, "set": {"val": seeded_val}},
                    {"op": "delete", "table": "items", "where_id": 1},
                    {"op": "select_all", "table": "items", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[2, "beta", seeded_val], [3, "gamma", 30]]},
                ],
            }
        ]

    if check_kind == "db.relational.constraint_enforcement":
        return [
            {
                "case_id": "db-constraint-pk-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "items", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "items", "row": {"id": 1, "name": "orig", "val": 42}},
                    {"op": "insert", "table": "items", "row": {"id": 1, "name": "dup", "val": 99}},
                    {"op": "select_all", "table": "items", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "error", "error_kind": "constraint"},
                    {"status": "ok", "rows": [[1, "orig", 42]]},
                ],
            }
        ]

    if check_kind == "db.relational.transaction_commit":
        return [
            {
                "case_id": "db-tx-commit-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "accounts", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "accounts", "row": {"id": 1, "name": "alice", "val": 100}},
                    {"op": "begin"},
                    {"op": "update", "table": "accounts", "where_id": 1, "set": {"val": seeded_val}},
                    {"op": "commit"},
                    {"op": "select_all", "table": "accounts", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[1, "alice", seeded_val]]},
                ],
            }
        ]

    if check_kind == "db.relational.transaction_rollback":
        return [
            {
                "case_id": "db-tx-rollback-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "accounts", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "insert", "table": "accounts", "row": {"id": 1, "name": "alice", "val": 100}},
                    {"op": "select_all", "table": "accounts", "order_by": "id"},
                    {"op": "begin"},
                    {"op": "update", "table": "accounts", "where_id": 1, "set": {"val": 9999}},
                    {"op": "rollback"},
                    {"op": "select_all", "table": "accounts", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[1, "alice", 100]]},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[1, "alice", 100]]},
                ],
            }
        ]

    if check_kind == "db.relational.reconnect_persistence":
        return [
            {
                "case_id": "db-reconnect-001",
                "seed": seed,
                "operation": "db_session",
                "protocol_version": PROTOCOL_VERSION,
                "operations": [
                    {"op": "create_table", "table": "records", "columns": ["id INTEGER PRIMARY KEY", "name TEXT NOT NULL", "val INTEGER NOT NULL"]},
                    {"op": "begin"},
                    {"op": "insert", "table": "records", "row": {"id": 7, "name": seeded_name, "val": seeded_val}},
                    {"op": "commit"},
                    {"op": "reconnect"},
                    {"op": "select_all", "table": "records", "order_by": "id"},
                ],
                "expected_steps": [
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok"},
                    {"status": "ok", "rows": [[7, seeded_name, seeded_val]]},
                ],
            }
        ]

    return []


def evaluate_db_case_observations(
    check_kind: str,
    case_observations: List[Dict[str, Any]],
    seed: Optional[int] = None,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Independently evaluate collected relational database observations."""
    resolved_seed = seed if seed is not None else DEFAULT_SEED
    expected_cases = generate_db_reference_cases(check_kind, seed=resolved_seed)
    if not expected_cases:
        return "error", f"No central database reference generator for '{check_kind}'.", []

    expected_by_id = {c["case_id"]: c for c in expected_cases}
    seen_ids: set = set()
    coverage_errors: List[str] = []

    for cobs in case_observations:
        cid = str(cobs.get("case_id", ""))
        if cid in seen_ids:
            coverage_errors.append(f"Duplicate case_id '{cid}' observed.")
        seen_ids.add(cid)
        if cid not in expected_by_id:
            coverage_errors.append(f"Unexpected case_id '{cid}' not in central reference set.")

    missing_ids = [cid for cid in expected_by_id if cid not in seen_ids]
    if missing_ids:
        coverage_errors.append(
            f"Missing mandatory database reference case(s): {', '.join(missing_ids)} "
            f"(observed {len(seen_ids)}/{len(expected_by_id)})."
        )

    evaluated: List[Dict[str, Any]] = []
    any_error = False
    any_failed = bool(coverage_errors)

    for cobs in case_observations:
        case_id = str(cobs.get("case_id", ""))
        ref_case = expected_by_id.get(case_id)
        raw_stdout = str(cobs.get("raw_stdout", ""))
        raw_stderr = str(cobs.get("raw_stderr", ""))
        exit_code = cobs.get("exit_code")
        timed_out = bool(cobs.get("timed_out", False))
        launch_error = cobs.get("launch_error")

        base_eval: Dict[str, Any] = {
            "case_id": case_id,
            "seed": resolved_seed,
            "operation": cobs.get("operation"),
            "protocol_version": PROTOCOL_VERSION,
            "operations": cobs.get("operations"),
            "expected_steps": ref_case["expected_steps"] if ref_case else None,
            "observed_results": None,
            "exit_code": exit_code,
        }

        if ref_case is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = f"Unexpected case_id '{case_id}' not in central reference set."
            evaluated.append(base_eval)
            continue

        if (
            cobs.get("operation") != "db_session"
            or cobs.get("operations") != ref_case["operations"]
            or (seed is not None and cobs.get("seed") != resolved_seed)
        ):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Observation for '{case_id}' does not match centrally generated "
                f"operations/seed (expected seed={resolved_seed}, got {cobs.get('seed')!r})."
            )
            evaluated.append(base_eval)
            continue

        if timed_out or launch_error:
            any_error = True
            base_eval["status"] = "error"
            base_eval["reason"] = launch_error or "Target invocation timed out."
            evaluated.append(base_eval)
            continue

        parsed, parse_err = parse_protocol_response(raw_stdout, raw_stderr, case_id)
        if parse_err is not None or parsed is None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = parse_err or "Invalid protocol response."
            evaluated.append(base_eval)
            continue

        ignored = [k for k in ("passed", "verdict", "expected_results", "expected_steps") if k in parsed]
        if ignored:
            base_eval["ignored_target_fields"] = ignored
        if isinstance(parsed.get("bridge_meta"), dict):
            base_eval["bridge_meta"] = parsed["bridge_meta"]

        if parsed.get("status") == "bridge_error":
            any_failed = True
            raw_err = parsed.get("error")
            base_eval["status"] = "failed"
            if isinstance(raw_err, dict):
                base_eval["observed_error"] = raw_err
                base_eval["reason"] = (
                    f"Bridge/invocation failure ({raw_err.get('code', 'bridge_error')}): "
                    f"{raw_err.get('message', 'Target binding failed to execute cleanly.')}"
                )
            elif raw_err is None:
                base_eval["reason"] = "Bridge/invocation failure (bridge_error): missing error details."
            else:
                base_eval["observed_error"] = raw_err
                base_eval["reason"] = (
                    f"Malformed bridge_error 'error' field (expected object, got {type(raw_err).__name__})."
                )
            evaluated.append(base_eval)
            continue

        if exit_code != 0 or parsed.get("status") != "ok" or "error" in parsed:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Expected status='ok' and exit_code=0; got status={parsed.get('status')!r}, exit_code={exit_code!r}."
            )
            evaluated.append(base_eval)
            continue

        obs_results = parsed.get("results")
        base_eval["observed_results"] = obs_results
        exp_steps = ref_case["expected_steps"]

        if not isinstance(obs_results, list) or len(obs_results) != len(exp_steps):
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = (
                f"Observed 'results' must be a list of length {len(exp_steps)}; "
                f"got {type(obs_results).__name__} len={len(obs_results) if isinstance(obs_results, list) else 'N/A'}."
            )
            evaluated.append(base_eval)
            continue

        step_err: Optional[str] = None
        for idx, (obs_s, exp_s) in enumerate(zip(obs_results, exp_steps)):
            if not isinstance(obs_s, dict):
                step_err = f"Step {idx} observation must be an object; got {type(obs_s).__name__}."
                break
            if obs_s.get("status") != exp_s["status"]:
                step_err = (
                    f"Step {idx} status mismatch: observed={obs_s.get('status')!r}, expected={exp_s['status']!r}."
                )
                break
            if "rows" in exp_s:
                obs_rows = obs_s.get("rows")
                if obs_rows != exp_s["rows"]:
                    step_err = (
                        f"Step {idx} query rows mismatch: observed={obs_rows!r}, expected={exp_s['rows']!r}."
                    )
                    break

        if step_err is not None:
            any_failed = True
            base_eval["status"] = "failed"
            base_eval["reason"] = step_err
        else:
            base_eval["status"] = "passed"
            base_eval["reason"] = "All database session steps matched UTAVO expected state."

        evaluated.append(base_eval)

    if coverage_errors:
        evaluated.append({"case_id": "__coverage__", "status": "failed", "reason": "; ".join(coverage_errors)})

    if any_failed:
        if coverage_errors:
            return "failed", "; ".join(coverage_errors), evaluated
        failed_ids = [c["case_id"] for c in evaluated if c.get("status") == "failed"]
        return "failed", f"Failed {len(failed_ids)}/{len(evaluated)} database case(s): {', '.join(failed_ids)}.", evaluated
    if any_error:
        return "error", "One or more database cases timed out or failed to launch.", evaluated
    return "passed", f"All {len(evaluated)}/{len(expected_cases)} database case(s) passed independent evaluation.", evaluated
