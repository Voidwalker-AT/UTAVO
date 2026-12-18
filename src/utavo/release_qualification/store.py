"""UTAVO v1.5.0 Phase 3 ? Durable Release Pipeline Store (reuses existing UTAVO SQLite Database)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..dogfood.durable_store import probe_process_liveness
from ..persistence.database import Database
from .plan import ApprovalRecord, PlanState, ResolvedExecutionPlan

ACTIVE_STATUSES = ("PENDING", "RUNNING")


def _win32_probe_process(pid: int) -> Dict[str, Any]:
    """Zero-dependency Win32 ctypes probe for liveness, creation time, executable path, and parent PID."""
    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    ERROR_ACCESS_DENIED = 5
    ERROR_INVALID_PARAMETER = 87

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        err = ctypes.get_last_error()
        if err == ERROR_ACCESS_DENIED:
            return {"state": "UNKNOWN", "create_time": None, "exe": None, "ppid": None, "raw_status": "ACCESS_DENIED"}
        if err == ERROR_INVALID_PARAMETER:
            return {"state": "EXITED", "create_time": None, "exe": None, "ppid": None, "raw_status": "EXITED"}
        return {"state": "UNKNOWN", "create_time": None, "exe": None, "ppid": None, "raw_status": f"WIN32_ERR_{err}"}

    try:
        exit_code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return {"state": "UNKNOWN", "create_time": None, "exe": None, "ppid": None, "raw_status": "GET_EXIT_CODE_FAILED"}
        if exit_code.value != STILL_ACTIVE:
            return {"state": "EXITED", "create_time": None, "exe": None, "ppid": None, "raw_status": f"EXITED_{exit_code.value}"}

        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        ctime: Optional[float] = None
        if kernel32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            ft = (ct.dwHighDateTime << 32) | ct.dwLowDateTime
            # Convert Windows FILETIME (100-ns ticks since 1601-01-01) to Unix epoch seconds
            ctime = (ft - 116444736000000000) / 10_000_000.0

        exe_path: Optional[str] = None
        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_len.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
            exe_path = buf.value

        return {"state": "ALIVE", "create_time": ctime, "exe": exe_path, "ppid": None, "raw_status": "ALIVE"}
    finally:
        kernel32.CloseHandle(handle)


def _list_process_descendants(root_pid: int) -> List[int]:
    """Return descendant PIDs of root_pid (bottom-up order) using zero-dependency Win32 Toolhelp32 or /proc."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == INVALID_HANDLE_VALUE or not snap:
            return []
        children_map: Dict[int, List[int]] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    children_map.setdefault(int(pe.th32ParentProcessID), []).append(int(pe.th32ProcessID))
                    if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            kernel32.CloseHandle(snap)

        # BFS from root_pid then reverse for bottom-up termination
        ordered: List[int] = []
        queue = list(children_map.get(int(root_pid), []))
        seen = {int(root_pid)}
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            ordered.append(cur)
            queue.extend(children_map.get(cur, []))
        return list(reversed(ordered))
    return []


def _probe_pid_info(
    pid: int,
    expected_create_time: Optional[float] = None,
    expected_exe: Optional[str] = None,
    expected_ppid: Optional[int] = None,
) -> Dict[str, Any]:
    """Probe process liveness and identity without ever treating UNKNOWN as EXITED."""
    if os.name == "nt":
        w = _win32_probe_process(pid)
        state = w["state"]
        ctime = w["create_time"]
        exe_path = w["exe"]
        ppid = w["ppid"]
        status_str = w["raw_status"]
    else:
        raw = probe_process_liveness(pid)
        status_str = raw if isinstance(raw, str) else str(raw)
        upper = status_str.upper()
        if upper in ("ALIVE", "RUNNING", "TRUE"):
            state = "ALIVE"
        elif upper in ("DEAD", "EXITED", "NOT_FOUND", "FALSE"):
            state = "EXITED"
        else:
            state = "UNKNOWN"
        ctime = None
        exe_path = None
        ppid = None
        proc_dir = Path(f"/proc/{pid}")
        if state == "ALIVE" and proc_dir.exists():
            try:
                ctime = float(proc_dir.stat().st_ctime)
            except OSError:
                pass
            try:
                exe_path = os.readlink(str(proc_dir / "exe"))
            except OSError:
                pass

    alive = state == "ALIVE"
    liveness_unknown = state == "UNKNOWN"
    pid_reused = False
    if alive and expected_create_time is not None and ctime is not None:
        if abs(ctime - float(expected_create_time)) > 2.0:
            pid_reused = True

    exe_mismatch = False
    if alive and expected_exe and exe_path:
        norm_exp = os.path.normcase(os.path.abspath(expected_exe))
        norm_act = os.path.normcase(os.path.abspath(exe_path))
        if norm_exp != norm_act and os.path.normcase(os.path.basename(norm_exp)) != os.path.normcase(os.path.basename(norm_act)):
            exe_mismatch = True

    ppid_mismatch = False
    if alive and expected_ppid is not None and ppid is not None and int(ppid) != int(expected_ppid):
        ppid_mismatch = True

    identity_verified = alive and (not pid_reused) and (not exe_mismatch)
    return {
        "pid": pid,
        "state": state,
        "alive": alive,
        "liveness_unknown": liveness_unknown,
        "create_time": ctime,
        "exe": exe_path,
        "ppid": ppid,
        "pid_reused": pid_reused,
        "exe_mismatch": exe_mismatch,
        "ppid_mismatch": ppid_mismatch,
        "identity_verified": identity_verified,
        "raw_status": status_str,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DurableReleaseStore:
    """Durable SQLite persistence for release plans, approvals, pipeline runs, stages, and Flight Recorder events."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._db.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS release_plans (
                    plan_id TEXT PRIMARY KEY,
                    profile_id TEXT NOT NULL,
                    target_project TEXT NOT NULL,
                    target_revision TEXT NOT NULL,
                    execution_environment TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS release_approvals (
                    approval_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    target_revision TEXT NOT NULL,
                    execution_environment TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    notes TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS release_runs (
                    run_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    target_project TEXT NOT NULL,
                    target_revision TEXT NOT NULL,
                    execution_environment TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_stage TEXT,
                    worker_pid INTEGER,
                    worker_create_time REAL,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    evidence_dir TEXT NOT NULL,
                    cleanup_status TEXT NOT NULL DEFAULT 'PENDING',
                    verdict_json TEXT,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE TABLE IF NOT EXISTS release_stage_runs (
                    run_id TEXT NOT NULL,
                    stage_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pid INTEGER,
                    process_create_time REAL,
                    exit_code INTEGER,
                    receipt_json TEXT,
                    started_at TEXT,
                    finished_at TEXT,
                    PRIMARY KEY (run_id, stage_id)
                );
                CREATE TABLE IF NOT EXISTS release_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    stage_id TEXT,
                    event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )

    def save_plan(self, plan: ResolvedExecutionPlan) -> None:
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO release_plans
                (plan_id, profile_id, target_project, target_revision, execution_environment, plan_hash, state, plan_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.plan_id,
                    plan.profile_id,
                    plan.target_project,
                    plan.target_revision,
                    plan.execution_environment,
                    plan.plan_hash,
                    plan.state.value,
                    plan.model_dump_json(),
                    plan.created_at,
                ),
            )

    def get_plan(self, plan_id: str) -> Optional[ResolvedExecutionPlan]:
        with self._db.connect() as conn:
            row = conn.execute("SELECT plan_json FROM release_plans WHERE plan_id = ?", (plan_id,)).fetchone()
        if not row:
            return None
        return ResolvedExecutionPlan.model_validate_json(row["plan_json"])

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO release_approvals
                (approval_id, plan_id, plan_hash, target_revision, execution_environment, approved_by, approved_at, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval.approval_id,
                    approval.plan_id,
                    approval.plan_hash,
                    approval.target_revision,
                    approval.execution_environment,
                    approval.approved_by,
                    approval.approved_at,
                    approval.notes,
                ),
            )
            conn.execute(
                "UPDATE release_plans SET state = ? WHERE plan_id = ?",
                (PlanState.APPROVED_EXECUTION_PLAN.value, approval.plan_id),
            )

    def get_latest_approval(self, plan_id: str) -> Optional[ApprovalRecord]:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM release_approvals WHERE plan_id = ? ORDER BY approved_at DESC LIMIT 1",
                (plan_id,),
            ).fetchone()
        if not row:
            return None
        return ApprovalRecord(
            approval_id=row["approval_id"],
            plan_id=row["plan_id"],
            plan_hash=row["plan_hash"],
            target_revision=row["target_revision"],
            execution_environment=row["execution_environment"],
            approved_by=row["approved_by"],
            approved_at=row["approved_at"],
            notes=row["notes"],
        )

    def create_run(self, *, run_id: str, plan: ResolvedExecutionPlan, evidence_dir: Path) -> None:
        now = _utc_now()
        pid = os.getpid()
        liveness = _probe_pid_info(pid)
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT INTO release_runs
                (run_id, plan_id, plan_hash, target_project, target_revision, execution_environment,
                 status, current_stage, worker_pid, worker_create_time, cancel_requested,
                 evidence_dir, cleanup_status, verdict_json, started_at, updated_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL, ?, ?, 0, ?, 'PENDING', NULL, ?, ?, NULL)
                """,
                (
                    run_id,
                    plan.plan_id,
                    plan.plan_hash,
                    plan.target_project,
                    plan.target_revision,
                    plan.execution_environment,
                    pid,
                    liveness.get("create_time"),
                    str(evidence_dir),
                    now,
                    now,
                ),
            )

    def update_run(
        self,
        run_id: str,
        *,
        status: Optional[str] = None,
        current_stage: Optional[str] = None,
        cleanup_status: Optional[str] = None,
        verdict: Optional[Dict[str, Any]] = None,
        finished: bool = False,
    ) -> None:
        now = _utc_now()
        sets = ["updated_at = ?"]
        vals: List[Any] = [now]
        if status is not None:
            sets.append("status = ?")
            vals.append(status)
        if current_stage is not None:
            sets.append("current_stage = ?")
            vals.append(current_stage)
        if cleanup_status is not None:
            sets.append("cleanup_status = ?")
            vals.append(cleanup_status)
        if verdict is not None:
            sets.append("verdict_json = ?")
            vals.append(json.dumps(verdict, ensure_ascii=True))
        if finished:
            sets.append("finished_at = ?")
            vals.append(now)
        vals.append(run_id)
        with self._db.connect() as conn:
            conn.execute(f"UPDATE release_runs SET {', '.join(sets)} WHERE run_id = ?", vals)

    def upsert_stage_run(
        self,
        *,
        run_id: str,
        stage_id: str,
        status: str,
        pid: Optional[int] = None,
        process_create_time: Optional[float] = None,
        exit_code: Optional[int] = None,
        receipt: Optional[Dict[str, Any]] = None,
        started_at: Optional[str] = None,
        finished_at: Optional[str] = None,
    ) -> None:
        with self._db.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO release_stage_runs
                (run_id, stage_id, status, pid, process_create_time, exit_code, receipt_json, started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    stage_id,
                    status,
                    pid,
                    process_create_time,
                    exit_code,
                    json.dumps(receipt, ensure_ascii=True) if receipt is not None else None,
                    started_at,
                    finished_at,
                ),
            )

    def append_event(self, *, run_id: str, event_type: str, payload: Dict[str, Any], stage_id: Optional[str] = None) -> Dict[str, Any]:
        ts = _utc_now()
        with self._db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO release_events (run_id, stage_id, event_type, timestamp, payload_json) VALUES (?, ?, ?, ?, ?)",
                (run_id, stage_id, event_type, ts, json.dumps(payload, ensure_ascii=True)),
            )
            seq = cur.lastrowid
        return {"seq": seq, "run_id": run_id, "stage_id": stage_id, "event_type": event_type, "timestamp": ts, "payload": payload}

    def request_cancel(self, run_id: str) -> bool:
        import sqlite3
        conn = sqlite3.connect(str(self._db.db_path), timeout=5.0)
        try:
            cur = conn.execute(
                "UPDATE release_runs SET cancel_requested = 1, updated_at = ? WHERE run_id = ?",
                (_utc_now(), run_id),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def is_cancel_requested(self, run_id: str) -> bool:
        with self._db.connect() as conn:
            row = conn.execute("SELECT cancel_requested FROM release_runs WHERE run_id = ?", (run_id,)).fetchone()
        return bool(row and row["cancel_requested"])

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._db.connect() as conn:
            row = conn.execute("SELECT * FROM release_runs WHERE run_id = ?", (run_id,)).fetchone()
            if not row:
                return None
            stages = conn.execute("SELECT * FROM release_stage_runs WHERE run_id = ?", (run_id,)).fetchall()
        data = dict(row)
        data["verdict"] = json.loads(data["verdict_json"]) if data.get("verdict_json") else None
        data["stages"] = [
            {
                "stage_id": s["stage_id"],
                "status": s["status"],
                "pid": s["pid"],
                "process_create_time": s["process_create_time"],
                "exit_code": s["exit_code"],
                "started_at": s["started_at"],
                "finished_at": s["finished_at"],
                "receipt": json.loads(s["receipt_json"]) if s["receipt_json"] else None,
            }
            for s in stages
        ]
        # Enrich with live worker liveness (PID + create_time identity check)
        if data.get("worker_pid"):
            data["worker_liveness"] = _probe_pid_info(int(data["worker_pid"]), expected_create_time=data.get("worker_create_time"))
        return data

    def list_active_runs(self) -> List[Dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT run_id FROM release_runs WHERE status IN ('PENDING', 'RUNNING', 'RECONCILIATION_REQUIRED') ORDER BY started_at DESC"
            ).fetchall()
        return [r for r in (self.get_run(row["run_id"]) for row in rows) if r is not None]

    def get_timeline(self, run_id: str) -> List[Dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT seq, run_id, stage_id, event_type, timestamp, payload_json FROM release_events WHERE run_id = ? ORDER BY seq ASC",
                (run_id,),
            ).fetchall()
        return [
            {
                "seq": r["seq"],
                "run_id": r["run_id"],
                "stage_id": r["stage_id"],
                "event_type": r["event_type"],
                "timestamp": r["timestamp"],
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]

    def reattach_run(self, run_id: str) -> Dict[str, Any]:
        """Read-only reattachment to an active or persisted run; never replays side effects."""
        run = self.get_run(run_id)
        if run is None:
            raise KeyError(f"Release pipeline run not found: {run_id}")
        return {
            "run": run,
            "timeline_event_count": len(self.get_timeline(run_id)),
            "replayed_side_effects": False,
            "mode": "READ_ONLY_REATTACH",
        }

    def reconcile_run(self, run_id: str) -> Dict[str, Any]:
        """Conservatively reconcile an interrupted run using PID + create_time identity; NEVER auto-replays."""
        run = self.get_run(run_id)
        if run is None:
            raise KeyError(f"Release pipeline run not found: {run_id}")
        if run["status"] not in ("PENDING", "RUNNING", "RECONCILIATION_REQUIRED"):
            return {
                "run_id": run_id,
                "status": run["status"],
                "action": "NO_OP_TERMINAL",
                "replayed_side_effects": False,
            }
        liveness = run.get("worker_liveness") or {}
        if liveness.get("liveness_unknown") or liveness.get("state") == "UNKNOWN":
            self.update_run(
                run_id,
                status="RECONCILIATION_REQUIRED",
                cleanup_status="LIVENESS_UNKNOWN",
                finished=False,
            )
            self.append_event(
                run_id=run_id,
                event_type="RUN_RECONCILE_DEFERRED_UNKNOWN_LIVENESS",
                payload={"worker_liveness": liveness, "replayed_side_effects": False},
            )
            return {
                "run_id": run_id,
                "status": "RECONCILIATION_REQUIRED",
                "action": "LIVENESS_UNKNOWN_MANUAL_CHECK_REQUIRED",
                "reason": "worker_liveness_unknown_not_treated_as_exited",
                "worker_liveness": liveness,
                "liveness_unknown": True,
                "replayed_side_effects": False,
            }
        if liveness.get("alive") and not liveness.get("pid_reused"):
            return {
                "run_id": run_id,
                "status": run["status"],
                "action": "STILL_ALIVE_NO_REPLAY",
                "worker_liveness": liveness,
                "replayed_side_effects": False,
            }
        # Worker dead or PID reused -> mark INCONCLUSIVE / CANCELLED without replaying
        new_status = "CANCELLED" if run.get("cancel_requested") else "INCONCLUSIVE"
        reason = "pid_reused_worker_lost" if liveness.get("pid_reused") else "worker_terminated_unexpectedly"
        self.update_run(
            run_id,
            status=new_status,
            cleanup_status="RECONCILED_CONSERVATIVELY",
            verdict={
                "overall": "VERIFIED_FAIL" if new_status == "INCONCLUSIVE" else "CANCELLED",
                "reconciliation_reason": reason,
                "auto_replay_attempted": False,
            },
            finished=True,
        )
        self.append_event(
            run_id=run_id,
            event_type="RUN_RECONCILED",
            payload={"new_status": new_status, "reason": reason, "replayed_side_effects": False},
        )
        return {
            "run_id": run_id,
            "status": new_status,
            "action": "RECONCILED_CONSERVATIVELY",
            "reason": reason,
            "worker_liveness": liveness,
            "replayed_side_effects": False,
        }
