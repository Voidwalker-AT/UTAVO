"""Process-independent durable SQLite store for Dogfood run lifecycle, action journal,
cross-process cancellation, and conservative interrupted-run reconciliation (U-01, U-02)."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .models import (
    ActionJournalState,
    CleanupState,
    DogfoodRun,
    DogfoodVerdict,
    RunLifecycleState,
    TERMINAL_LIFECYCLE_STATES,
    utc_now_iso,
)

_ACTIVE_STATES = frozenset({
    RunLifecycleState.STARTING.value,
    RunLifecycleState.RUNNING.value,
    RunLifecycleState.CANCELLING.value,
})


def get_process_creation_time(pid: int) -> Optional[str]:
    """Return a stable creation-time token for pid (Windows FILETIME int string) or None."""
    if pid <= 0:
        return None
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return None
            try:
                ct = wintypes.FILETIME()
                et = wintypes.FILETIME()
                kt = wintypes.FILETIME()
                ut = wintypes.FILETIME()
                if not kernel32.GetProcessTimes(
                    handle,
                    ctypes.byref(ct),
                    ctypes.byref(et),
                    ctypes.byref(kt),
                    ctypes.byref(ut),
                ):
                    return None
                val = (ct.dwHighDateTime << 32) | ct.dwLowDateTime
                return str(val)
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return None
    return None


def is_process_alive_with_identity(pid: Optional[int], expected_creation_time: Optional[str] = None) -> bool:
    """Verify whether pid is currently running AND matches expected_creation_time (if provided)."""
    if not pid or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                if exit_code.value != STILL_ACTIVE:
                    return False
                if expected_creation_time:
                    ct = wintypes.FILETIME()
                    et = wintypes.FILETIME()
                    kt = wintypes.FILETIME()
                    ut = wintypes.FILETIME()
                    if kernel32.GetProcessTimes(
                        handle,
                        ctypes.byref(ct),
                        ctypes.byref(et),
                        ctypes.byref(kt),
                        ctypes.byref(ut),
                    ):
                        actual = str((ct.dwHighDateTime << 32) | ct.dwLowDateTime)
                        if actual != str(expected_creation_time):
                            return False
                return True
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False




def probe_process_liveness(
    pid: Optional[int],
    expected_creation_time: Optional[str] = None,
    *,
    creation_time_fn: Optional[Any] = None,
    pid_exists_fn: Optional[Any] = None,
) -> str:
    """PID-reuse-safe liveness probe returning ALIVE, EXITED, or UNKNOWN."""
    if pid is None or pid <= 0:
        return "EXITED"
    try:
        if pid_exists_fn is not None:
            exists = bool(pid_exists_fn(pid))
        else:
            import psutil
            exists = bool(psutil.pid_exists(pid))
    except Exception:
        return "UNKNOWN"
    if not exists:
        return "EXITED"
    if expected_creation_time:
        try:
            actual_ct = creation_time_fn(pid) if creation_time_fn is not None else get_process_creation_time(pid)
        except Exception:
            return "UNKNOWN"
        if actual_ct is None:
            return "UNKNOWN"
        if str(actual_ct) != str(expected_creation_time):
            # PID has been recycled by a different process
            return "EXITED"
    return "ALIVE"


def _query_ulvo_session_state(
    session_id: str,
    *,
    ulvo_bin: Optional[str] = None,
    ulvo_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Read-only check via `ulvo --json session ls` to inspect whether session_id is still active."""
    bin_path = ulvo_bin or "ulvo"
    try:
        proc = subprocess.run(
            [bin_path, "--json", "session", "ls"],
            env=ulvo_env,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if proc.returncode != 0:
            return {"checked": False, "present": None, "error": proc.stderr.strip() or proc.stdout.strip()}
        raw = proc.stdout.strip()
        if not raw:
            return {"checked": True, "present": False, "session": None}
        parsed = json.loads(raw)
        sessions = parsed if isinstance(parsed, list) else parsed.get("sessions", []) if isinstance(parsed, dict) else []
        for s in sessions:
            if isinstance(s, dict) and s.get("session_id") == session_id:
                return {"checked": True, "present": True, "session": s}
        return {"checked": True, "present": False, "session": None}
    except Exception as exc:
        return {"checked": False, "present": None, "error": str(exc)}


class DurableDogfoodStore:
    """Thread-safe, multi-process-safe SQLite store for durable Dogfood run state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else db_path
        self._is_memory = str(db_path) == ":memory:"
        if not self._is_memory:
            self.ensure_tables()

    @contextmanager
    def _connect(self) -> Iterator[Optional[sqlite3.Connection]]:
        if self._is_memory:
            yield None
            return
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def ensure_tables(self) -> None:
        if self._is_memory:
            return
        with self._connect() as conn:
            if conn is None:
                return
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dogfood_runs (
                    run_id TEXT PRIMARY KEY,
                    scenario_id TEXT NOT NULL,
                    scenario_name TEXT NOT NULL,
                    scenario_hash TEXT NOT NULL,
                    project_id TEXT,
                    module_id TEXT,
                    target_product TEXT NOT NULL,
                    target_version TEXT,
                    interaction_provider TEXT NOT NULL,
                    runtime_provider TEXT NOT NULL DEFAULT 'native',
                    verdict TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    evidence_dir TEXT,
                    cleanup_succeeded INTEGER NOT NULL DEFAULT 1,
                    cancelled INTEGER NOT NULL DEFAULT 0,
                    run_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dogfood_run_lifecycle (
                    run_id TEXT PRIMARY KEY,
                    scenario_id TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    cleanup_state TEXT NOT NULL DEFAULT 'PENDING',
                    worker_pid INTEGER,
                    worker_pid_creation_time TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    cancel_requested_at TEXT,
                    cancel_reason TEXT,
                    cancel_requested_by TEXT,
                    current_step_id TEXT,
                    current_action_id TEXT,
                    last_heartbeat_at TEXT,
                    ulvo_session_id TEXT,
                    ulvo_session_status TEXT,
                    evidence_dir TEXT,
                    disposable_dir TEXT,
                    owned_pids_json TEXT NOT NULL DEFAULT '[]',
                    reconciliation_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dogfood_action_journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    journal_state TEXT NOT NULL,
                    intent_json TEXT,
                    receipt_json TEXT,
                    verdict TEXT,
                    error TEXT,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(run_id, action_id)
                );
                CREATE INDEX IF NOT EXISTS idx_dogfood_lifecycle_state ON dogfood_run_lifecycle(lifecycle_state, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_dogfood_action_journal_run ON dogfood_action_journal(run_id, step_index ASC);
                """
            )

    def upsert_run_snapshot(self, run: DogfoodRun) -> None:
        """Persist or update the DogfoodRun row immediately (U-02: before first side effect and at completion)."""
        if self._is_memory:
            return
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                """
                INSERT OR REPLACE INTO dogfood_runs (
                    run_id, scenario_id, scenario_name, scenario_hash, project_id, module_id,
                    target_product, target_version, interaction_provider, runtime_provider,
                    verdict, started_at, finished_at, duration_ms, evidence_dir,
                    cleanup_succeeded, cancelled, run_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    run.scenario_id,
                    run.scenario_name,
                    run.scenario_hash,
                    run.project_id,
                    run.module_id,
                    run.target_product,
                    run.target_version,
                    run.provider_identity.interaction_provider,
                    run.provider_identity.runtime_provider,
                    run.verdict.value,
                    run.started_at,
                    run.finished_at,
                    run.duration_ms,
                    run.evidence_dir,
                    1 if run.cleanup_receipt.succeeded else 0,
                    1 if run.cancelled else 0,
                    run.model_dump_json(),
                ),
            )

    def create_lifecycle(
        self,
        *,
        run_id: str,
        scenario_id: str,
        evidence_dir: Path,
        disposable_dir: Optional[Path] = None,
        worker_pid: Optional[int] = None,
        worker_pid_creation_time: Optional[str] = None,
    ) -> None:
        if self._is_memory:
            return
        now = utc_now_iso()
        pid = worker_pid if worker_pid is not None else os.getpid()
        ct = worker_pid_creation_time if worker_pid_creation_time is not None else get_process_creation_time(pid)
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                """
                INSERT OR REPLACE INTO dogfood_run_lifecycle (
                    run_id, scenario_id, lifecycle_state, cleanup_state,
                    worker_pid, worker_pid_creation_time, cancel_requested,
                    last_heartbeat_at, evidence_dir, disposable_dir,
                    owned_pids_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, '[]', ?, ?)
                """,
                (
                    run_id,
                    scenario_id,
                    RunLifecycleState.STARTING.value,
                    CleanupState.PENDING.value,
                    pid,
                    ct,
                    now,
                    str(evidence_dir),
                    str(disposable_dir) if disposable_dir else None,
                    now,
                    now,
                ),
            )

    def update_lifecycle(
        self,
        run_id: str,
        *,
        lifecycle_state: Optional[RunLifecycleState] = None,
        cleanup_state: Optional[CleanupState] = None,
        current_step_id: Optional[str] = None,
        current_action_id: Optional[str] = None,
        owned_pids: Optional[List[int]] = None,
        ulvo_session_id: Optional[str] = None,
        ulvo_session_status: Optional[str] = None,
        disposable_dir: Optional[Path] = None,
        reconciliation: Optional[Dict[str, Any]] = None,
        heartbeat: bool = True,
    ) -> None:
        if self._is_memory:
            return
        now = utc_now_iso()
        sets: List[str] = ["updated_at = ?"]
        params: List[Any] = [now]
        if heartbeat:
            sets.append("last_heartbeat_at = ?")
            params.append(now)
        if lifecycle_state is not None:
            sets.append("lifecycle_state = ?")
            params.append(lifecycle_state.value if isinstance(lifecycle_state, RunLifecycleState) else str(lifecycle_state))
        if cleanup_state is not None:
            sets.append("cleanup_state = ?")
            params.append(cleanup_state.value if isinstance(cleanup_state, CleanupState) else str(cleanup_state))
        if current_step_id is not None:
            sets.append("current_step_id = ?")
            params.append(current_step_id)
        if current_action_id is not None:
            sets.append("current_action_id = ?")
            params.append(current_action_id)
        if owned_pids is not None:
            sets.append("owned_pids_json = ?")
            params.append(json.dumps([int(p) for p in owned_pids]))
        if ulvo_session_id is not None:
            sets.append("ulvo_session_id = ?")
            params.append(ulvo_session_id)
        if ulvo_session_status is not None:
            sets.append("ulvo_session_status = ?")
            params.append(ulvo_session_status)
        if disposable_dir is not None:
            sets.append("disposable_dir = ?")
            params.append(str(disposable_dir))
        if reconciliation is not None:
            sets.append("reconciliation_json = ?")
            params.append(json.dumps(reconciliation, ensure_ascii=True, default=str))
        params.append(run_id)
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                f"UPDATE dogfood_run_lifecycle SET {', '.join(sets)} WHERE run_id = ?",
                tuple(params),
            )

    def record_action_intent(
        self,
        *,
        run_id: str,
        action_id: str,
        step_id: str,
        step_index: int,
        action: str,
        intent: Dict[str, Any],
    ) -> None:
        if self._is_memory:
            return
        now = utc_now_iso()
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                """
                INSERT OR REPLACE INTO dogfood_action_journal (
                    run_id, action_id, step_id, step_index, action,
                    journal_state, intent_json, started_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    action_id,
                    step_id,
                    int(step_index),
                    action,
                    ActionJournalState.INTENT_RECORDED.value,
                    json.dumps(intent, ensure_ascii=True, default=str),
                    now,
                    now,
                ),
            )

    def record_action_dispatched(self, run_id: str, action_id: str) -> None:
        if self._is_memory:
            return
        now = utc_now_iso()
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                """
                UPDATE dogfood_action_journal
                SET journal_state = ?, updated_at = ?
                WHERE run_id = ? AND action_id = ?
                """,
                (ActionJournalState.DISPATCHED.value, now, run_id, action_id),
            )

    def record_action_receipt(
        self,
        *,
        run_id: str,
        action_id: str,
        receipt: Dict[str, Any],
        verdict: str,
        error: Optional[str] = None,
        cancelled: bool = False,
    ) -> None:
        if self._is_memory:
            return
        now = utc_now_iso()
        j_state = ActionJournalState.CANCELLED.value if cancelled else ActionJournalState.RECEIPT_RECORDED.value
        with self._connect() as conn:
            if conn is None:
                return
            conn.execute(
                """
                UPDATE dogfood_action_journal
                SET journal_state = ?, receipt_json = ?, verdict = ?, error = ?, updated_at = ?
                WHERE run_id = ? AND action_id = ?
                """,
                (
                    j_state,
                    json.dumps(receipt, ensure_ascii=True, default=str),
                    verdict,
                    error,
                    now,
                    run_id,
                    action_id,
                ),
            )

    def get_action_journal(self, run_id: str) -> List[Dict[str, Any]]:
        if self._is_memory:
            return []
        with self._connect() as conn:
            if conn is None:
                return []
            rows = conn.execute(
                "SELECT * FROM dogfood_action_journal WHERE run_id = ? ORDER BY step_index ASC, id ASC",
                (run_id,),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["intent"] = json.loads(d.pop("intent_json")) if d.get("intent_json") else None
                d["receipt"] = json.loads(d.pop("receipt_json")) if d.get("receipt_json") else None
                out.append(d)
            return out

    def request_cancel(
        self,
        run_id: str,
        *,
        reason: str = "operator_cancel",
        requested_by: str = "operator",
    ) -> Dict[str, Any]:
        """Persist a durable cancellation request usable from any process (U-01)."""
        if self._is_memory:
            return {
                "run_id": run_id,
                "cancel_signalled": False,
                "durable": False,
                "status": "in_memory_db_not_cross_process",
            }
        now = utc_now_iso()
        with self._connect() as conn:
            if conn is None:
                return {"run_id": run_id, "cancel_signalled": False, "durable": False, "status": "unavailable"}
            row = conn.execute(
                "SELECT * FROM dogfood_run_lifecycle WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                run_row = conn.execute("SELECT verdict FROM dogfood_runs WHERE run_id = ?", (run_id,)).fetchone()
                if run_row is not None:
                    return {
                        "run_id": run_id,
                        "cancel_signalled": False,
                        "durable": True,
                        "status": "already_terminal",
                        "verdict": run_row["verdict"],
                    }
                return {
                    "run_id": run_id,
                    "cancel_signalled": False,
                    "durable": True,
                    "status": "not_found",
                }

            state = str(row["lifecycle_state"])
            if state in TERMINAL_LIFECYCLE_STATES:
                return {
                    "run_id": run_id,
                    "cancel_signalled": False,
                    "durable": True,
                    "status": "already_terminal",
                    "lifecycle_state": state,
                }
            if int(row["cancel_requested"] or 0) == 1:
                return {
                    "run_id": run_id,
                    "cancel_signalled": True,
                    "already_requested": True,
                    "durable": True,
                    "status": "cancel_already_requested",
                    "lifecycle_state": state,
                    "cancel_requested_at": row["cancel_requested_at"],
                }

            new_state = RunLifecycleState.CANCELLING.value if state in _ACTIVE_STATES else state
            conn.execute(
                """
                UPDATE dogfood_run_lifecycle
                SET cancel_requested = 1,
                    cancel_requested_at = ?,
                    cancel_reason = ?,
                    cancel_requested_by = ?,
                    lifecycle_state = ?,
                    updated_at = ?
                WHERE run_id = ?
                """,
                (now, reason, requested_by, new_state, now, run_id),
            )
            return {
                "run_id": run_id,
                "cancel_signalled": True,
                "already_requested": False,
                "durable": True,
                "status": "cancel_requested",
                "lifecycle_state": new_state,
                "cancel_requested_at": now,
            }

    def is_cancel_requested(self, run_id: str) -> Tuple[bool, Optional[str]]:
        if self._is_memory:
            return False, None
        with self._connect() as conn:
            if conn is None:
                return False, None
            row = conn.execute(
                "SELECT cancel_requested, cancel_requested_at FROM dogfood_run_lifecycle WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if not row:
                return False, None
            return bool(row["cancel_requested"]), row["cancel_requested_at"]

    def _enrich_lifecycle_row(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["cancel_requested"] = bool(d.get("cancel_requested"))
        d["owned_pids"] = json.loads(d.pop("owned_pids_json") or "[]")
        d["reconciliation"] = json.loads(d.pop("reconciliation_json")) if d.get("reconciliation_json") else None
        state = d.get("lifecycle_state")
        worker_pid = d.get("worker_pid")
        worker_ct = d.get("worker_pid_creation_time")
        alive = is_process_alive_with_identity(worker_pid, worker_ct) if state in _ACTIVE_STATES else False
        d["worker_alive"] = alive
        d["needs_reconciliation"] = (state in _ACTIVE_STATES and not alive) or (
            state == RunLifecycleState.RECONCILIATION_REQUIRED.value
        )
        return d

    def get_run_status(self, run_id: str) -> Optional[Dict[str, Any]]:
        if self._is_memory:
            return None
        with self._connect() as conn:
            if conn is None:
                return None
            row = conn.execute(
                "SELECT * FROM dogfood_run_lifecycle WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if not row:
                return None
            status = self._enrich_lifecycle_row(row)
            status["action_journal"] = self.get_action_journal(run_id)
            run_row = conn.execute(
                "SELECT verdict, finished_at, duration_ms, cleanup_succeeded, cancelled FROM dogfood_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if run_row:
                status["verdict"] = run_row["verdict"]
                status["finished_at"] = run_row["finished_at"]
                status["duration_ms"] = run_row["duration_ms"]
                status["cleanup_succeeded"] = bool(run_row["cleanup_succeeded"])
                status["cancelled"] = bool(run_row["cancelled"])
            return status

    def list_active_runs(self) -> List[Dict[str, Any]]:
        if self._is_memory:
            return []
        with self._connect() as conn:
            if conn is None:
                return []
            rows = conn.execute(
                """
                SELECT * FROM dogfood_run_lifecycle
                WHERE lifecycle_state IN ('STARTING', 'RUNNING', 'CANCELLING', 'RECONCILIATION_REQUIRED')
                ORDER BY updated_at DESC
                """
            ).fetchall()
            return [self._enrich_lifecycle_row(r) for r in rows]

    def reconcile_interrupted_run(
        self,
        run_id: str,
        *,
        ulvo_bin: Optional[str] = None,
        ulvo_env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Conservatively reconcile an interrupted run without auto-replaying side-effecting steps (U-02)."""
        status = self.get_run_status(run_id)
        if status is None:
            return {"run_id": run_id, "reconciled": False, "status": "not_found"}

        state = status["lifecycle_state"]
        if state in TERMINAL_LIFECYCLE_STATES:
            return {
                "run_id": run_id,
                "reconciled": False,
                "status": "already_terminal",
                "lifecycle_state": state,
            }
        if status.get("worker_alive"):
            return {
                "run_id": run_id,
                "reconciled": False,
                "status": "worker_still_alive",
                "worker_pid": status.get("worker_pid"),
                "lifecycle_state": state,
            }

        from .process_tree import OwnedProcessIdentity, verify_process_liveness

        now = utc_now_iso()
        rec_meta = status.get("reconciliation") or status.get("reconciliation_report") or {}
        close_owned_policy = rec_meta.get("close_owned_application", True)
        stored_idents_raw = rec_meta.get("owned_process_identities") or []
        stored_attached_raw = rec_meta.get("attached_process_identities") or []
        attached_pids_set = {
            int(item["pid"])
            for item in stored_attached_raw
            if isinstance(item, dict) and item.get("pid")
        }
        ident_by_pid: Dict[int, OwnedProcessIdentity] = {}
        for item in stored_idents_raw:
            if isinstance(item, dict) and item.get("pid"):
                pid_i = int(item["pid"])
                ident_by_pid[pid_i] = OwnedProcessIdentity(
                    pid=pid_i,
                    creation_time=item.get("creation_time"),
                    executable_path=item.get("executable_path"),
                    parent_pid=item.get("parent_pid"),
                    role=str(item.get("role", "owned")),
                    ownership=str(item.get("ownership", "UTAVO_CREATED")),
                    termination_authorized=bool(item.get("termination_authorized", True)),
                )
        for p in status.get("owned_pids", []):
            pid_i = int(p)
            if pid_i > 0 and pid_i not in ident_by_pid and pid_i not in attached_pids_set:
                ident_by_pid[pid_i] = OwnedProcessIdentity(pid=pid_i, role="legacy_pid_only")

        residual_pids: List[int] = []
        kept_alive_pids: List[int] = []
        detached_pids: List[int] = []
        unverified_pids: List[int] = []
        pid_reused_skipped: List[int] = []
        process_liveness_states: Dict[str, str] = {}
        for item in stored_attached_raw:
            if isinstance(item, dict) and item.get("pid"):
                apid = int(item["pid"])
                lv = verify_process_liveness(apid, expected_creation_time=item.get("creation_time"))
                process_liveness_states[str(apid)] = lv
                if lv == "ALIVE_VERIFIED":
                    detached_pids.append(apid)
                elif lv == "PID_REUSED":
                    pid_reused_skipped.append(apid)
        for pid_i, ident in sorted(ident_by_pid.items()):
            lv = verify_process_liveness(ident.pid, expected_creation_time=ident.creation_time)
            process_liveness_states[str(pid_i)] = lv
            if lv == "ALIVE_VERIFIED":
                if not ident.is_terminable_owned():
                    detached_pids.append(pid_i)
                elif close_owned_policy is False:
                    kept_alive_pids.append(pid_i)
                else:
                    residual_pids.append(pid_i)
            elif lv == "PID_REUSED":
                pid_reused_skipped.append(pid_i)
            elif lv in {"UNKNOWN_ACCESS_DENIED", "UNKNOWN", "UNKNOWN_IDENTITY"}:
                unverified_pids.append(pid_i)
        ulvo_sid = status.get("ulvo_session_id")
        ulvo_check: Optional[Dict[str, Any]] = None
        ulvo_still_present = False
        if ulvo_sid:
            ulvo_check = _query_ulvo_session_state(ulvo_sid, ulvo_bin=ulvo_bin, ulvo_env=ulvo_env)
            ulvo_still_present = bool(ulvo_check.get("present") is True or ulvo_check.get("checked") is False)

        unfinished_actions: List[Dict[str, Any]] = []
        with self._connect() as conn:
            if conn is not None:
                rows = conn.execute(
                    """
                    SELECT action_id, step_id, action, journal_state FROM dogfood_action_journal
                    WHERE run_id = ? AND journal_state IN ('INTENT_RECORDED', 'DISPATCHED')
                    """,
                    (run_id,),
                ).fetchall()
                for r in rows:
                    unfinished_actions.append(dict(r))
                conn.execute(
                    """
                    UPDATE dogfood_action_journal
                    SET journal_state = ?, error = COALESCE(error, 'Worker died before action receipt'), updated_at = ?
                    WHERE run_id = ? AND journal_state IN ('INTENT_RECORDED', 'DISPATCHED')
                    """,
                    (ActionJournalState.INTERRUPTED.value, now, run_id),
                )

        has_unconfirmed_cleanup = bool(residual_pids or unverified_pids or ulvo_still_present)
        new_lifecycle = (
            RunLifecycleState.RECONCILIATION_REQUIRED
            if has_unconfirmed_cleanup
            else RunLifecycleState.INTERRUPTED
        )
        if has_unconfirmed_cleanup:
            new_cleanup = CleanupState.CLEANUP_UNCONFIRMED
        elif kept_alive_pids:
            new_cleanup = CleanupState.KEPT_ALIVE
        elif detached_pids:
            new_cleanup = CleanupState.DETACHED
        else:
            new_cleanup = CleanupState.CLEANUP_CONFIRMED

        report: Dict[str, Any] = {
            "run_id": run_id,
            "reconciled_at": now,
            "previous_lifecycle_state": state,
            "new_lifecycle_state": new_lifecycle.value,
            "cleanup_state": new_cleanup.value,
            "kept_alive_pids": sorted(set(kept_alive_pids)),
            "detached_pids": sorted(set(detached_pids)),
            "close_owned_application": close_owned_policy,
            "auto_replayed": False,
            "worker_pid": status.get("worker_pid"),
            "worker_alive": False,
            "unfinished_actions": unfinished_actions,
            "residual_pids": residual_pids,
            "unverified_pids": unverified_pids,
            "pid_reused_skipped": pid_reused_skipped,
            "process_liveness_states": process_liveness_states,
            "owned_process_identities": [
                {
                    "pid": ident.pid,
                    "creation_time": ident.creation_time,
                    "executable_path": ident.executable_path,
                    "parent_pid": ident.parent_pid,
                    "role": ident.role,
                }
                for pid_i, ident in sorted(ident_by_pid.items())
                if pid_i in residual_pids or pid_i in unverified_pids
            ],
            "ulvo_session_id": ulvo_sid,
            "ulvo_session_check": ulvo_check,
        }

        self.update_lifecycle(
            run_id,
            lifecycle_state=new_lifecycle,
            cleanup_state=new_cleanup,
            reconciliation=report,
            heartbeat=False,
        )

        # Update persisted dogfood_runs row conservatively
        with self._connect() as conn:
            if conn is not None:
                run_row = conn.execute("SELECT run_json FROM dogfood_runs WHERE run_id = ?", (run_id,)).fetchone()
                if run_row:
                    try:
                        run_obj = DogfoodRun.model_validate_json(run_row["run_json"])
                        run_obj.interrupted = True
                        run_obj.lifecycle_state = new_lifecycle
                        run_obj.cleanup_state = new_cleanup
                        run_obj.reconciliation_required = has_unconfirmed_cleanup
                        run_obj.reconciliation_summary = report
                        run_obj.verdict = DogfoodVerdict.ERROR if has_unconfirmed_cleanup else DogfoodVerdict.INCONCLUSIVE
                        run_obj.finished_at = run_obj.finished_at or now
                        run_obj.cleanup_receipt.cleanup_state = new_cleanup
                        run_obj.cleanup_receipt.succeeded = not has_unconfirmed_cleanup
                        run_obj.cleanup_receipt.residual_pids = residual_pids
                        if "Worker interrupted before completion" not in " ".join(run_obj.errors):
                            run_obj.errors.append(
                                f"Worker interrupted before completion (state={new_lifecycle.value}, auto_replayed=False)."
                            )
                        conn.execute(
                            """
                            UPDATE dogfood_runs
                            SET verdict = ?, finished_at = ?, cleanup_succeeded = ?, run_json = ?
                            WHERE run_id = ?
                            """,
                            (
                                run_obj.verdict.value,
                                run_obj.finished_at,
                                1 if run_obj.cleanup_receipt.succeeded else 0,
                                run_obj.model_dump_json(),
                                run_id,
                            ),
                        )
                    except Exception:
                        pass

        ev_dir_str = status.get("evidence_dir")
        if ev_dir_str and Path(ev_dir_str).is_dir():
            try:
                (Path(ev_dir_str) / "reconciliation_report.json").write_text(
                    json.dumps(report, indent=2, ensure_ascii=True),
                    encoding="utf-8",
                )
            except Exception:
                pass

        return {"run_id": run_id, "reconciled": True, **report}


    def build_reconnect_plan(
        self,
        run_id: str,
        *,
        creation_time_fn: Optional[Any] = None,
        pid_exists_fn: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Inspect durable lifecycle, action journal, and PID-safe liveness without ever auto-replaying."""
        status = self.get_run_status(run_id)
        if not status:
            return {
                "found": False,
                "run_id": run_id,
                "liveness": "UNKNOWN",
                "auto_replay_permitted": False,
                "in_flight_actions": [],
                "requires_reconciliation": False,
            }
        journal = self.get_action_journal(run_id)
        in_flight = [
            j for j in journal
            if str(j.get("journal_state") or j.get("state") or "").upper() in ("PREPARED", "INTENT_RECORDED", "DISPATCHED", "UNKNOWN")
        ]
        target_pid = status.get("owned_pid") or status.get("target_pid") or status.get("worker_pid")
        target_ct = status.get("owned_pid_creation_time") or status.get("target_creation_time") or status.get("worker_pid_creation_time")
        liveness = probe_process_liveness(
            target_pid,
            target_ct,
            creation_time_fn=creation_time_fn,
            pid_exists_fn=pid_exists_fn,
        )
        lifecycle_state = str(status.get("lifecycle_state", ""))
        is_terminal = lifecycle_state in TERMINAL_LIFECYCLE_STATES
        requires_reconciliation = (not is_terminal) or bool(in_flight) or (
            liveness == "ALIVE" and is_terminal
        )
        return {
            "found": True,
            "run_id": run_id,
            "lifecycle_state": lifecycle_state,
            "liveness": liveness,
            "target_pid": target_pid,
            "target_creation_time": target_ct,
            "in_flight_actions": in_flight,
            "action_journal_count": len(journal),
            "auto_replay_permitted": False,
            "requires_reconciliation": requires_reconciliation,
            "ulvo_session_id": status.get("ulvo_session_id"),
            "cleanup_state": status.get("cleanup_state"),
        }

