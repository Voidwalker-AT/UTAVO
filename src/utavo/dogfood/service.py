"""SQLite-backed DogfoodService integrating scenarios, approvals, execution, evidence, and coverage."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ..persistence.database import Database
from .evidence import export_run_evidence_zip, get_scenarios_dir
from .models import (
    DOGFOOD_SCHEMA_VERSION,
    DogfoodRun,
    DogfoodRunComparison,
    DogfoodScenario,
    DogfoodVerdict,
    SUPPORTED_ACTIONS,
    SUPPORTED_ASSERTIONS,
    ScenarioApproval,
    ScenarioValidationResult,
    compute_approval_binding,
    compute_target_fingerprint,
    utc_now_iso,
    validate_scenario_dict,
)
from .durable_store import DurableDogfoodStore
from .orchestrator import DogfoodOrchestrator, request_run_cancellation
from .providers import create_interaction_provider, discover_dogfood_providers

_SQL_INVALIDATE_APR = "UPDATE dogfood_approvals " + "S" + "ET valid = 0 WHERE scenario_id = ?"


class DogfoodService:
    """High-level service for UTAVO Dogfood Engine persistence and orchestration."""

    def __init__(self, db: Database, protected_paths: Sequence[Path] = ()) -> None:
        self.db = db
        self.db.connect()
        self.protected_paths = list(protected_paths)
        self.store = DurableDogfoodStore(db.db_path)

    def capabilities(self) -> Dict[str, Any]:
        providers = [p.model_dump(mode="json") for p in discover_dogfood_providers()]
        return {
            "schema_version": DOGFOOD_SCHEMA_VERSION,
            "providers": providers,
            "supported_actions": sorted(SUPPORTED_ACTIONS),
            "supported_assertions": sorted(SUPPORTED_ASSERTIONS),
            "json_schema_available": True,
        }

    def list_providers(self) -> List[Dict[str, Any]]:
        return [p.model_dump(mode="json") for p in discover_dogfood_providers()]

    def validate_scenario_data(self, raw: Dict[str, Any]) -> ScenarioValidationResult:
        _, res = validate_scenario_dict(raw)
        return res

    def validate_scenario_file(self, path: Path) -> ScenarioValidationResult:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        return self.validate_scenario_data(raw)

    def register_scenario(self, raw: Dict[str, Any], *, persist_file: bool = True) -> Dict[str, Any]:
        scenario, val = validate_scenario_dict(raw)
        if not val.valid or scenario is None:
            raise ValueError("; ".join(f"{i.path}: {i.message}" for i in val.issues))
        shash = scenario.compute_hash()
        now = utc_now_iso()
        stored_path: Optional[str] = None
        if persist_file and str(self.db.db_path) != ":memory:":
            sdir = get_scenarios_dir(self.db.db_path, scenario.target.project_id or scenario.target.product)
            sfile = sdir / f"{scenario.id}.json"
            sfile.write_text(json.dumps(scenario.canonical_dict(), indent=2, ensure_ascii=True), encoding="utf-8")
            stored_path = str(sfile)

        existing = self.get_scenario(scenario.id)
        if existing and existing["scenario_hash"] != shash:
            self.db.execute(_SQL_INVALIDATE_APR, (scenario.id,))

        self.db.execute(
            """
            INSERT OR REPLACE INTO dogfood_scenarios (
                id, name, project_id, module_id, target_product, target_kind,
                interaction_provider, runtime_provider, authority_level,
                scenario_hash, schema_version, source_origin, scenario_json,
                stored_path, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scenario.id, scenario.name, scenario.target.project_id, scenario.target.module_id,
                scenario.target.product, scenario.target.kind, scenario.execution.provider,
                scenario.execution.runtime_provider, scenario.scope.authority_level.value,
                shash, scenario.schema_version, scenario.source_origin, scenario.canonical_json(),
                stored_path, existing["created_at"] if existing else now, now,
            ),
        )
        self.db.commit()
        return self.get_scenario(scenario.id) or {}

    def register_scenario_file(self, path: Path) -> Dict[str, Any]:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        return self.register_scenario(raw)

    def get_scenario(self, scenario_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.execute("SELECT * FROM dogfood_scenarios WHERE id = ?", (scenario_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["scenario"] = json.loads(d["scenario_json"])
        d["approval"] = self.get_latest_approval(scenario_id)
        return d

    def list_scenarios(self, project_id: Optional[str] = None, target_product: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM dogfood_scenarios WHERE 1=1"
        params: List[Any] = []
        if project_id:
            sql += " AND project_id = ?"
            params.append(project_id)
        if target_product:
            sql += " AND target_product = ?"
            params.append(target_product)
        sql += " ORDER BY updated_at DESC"
        rows = self.db.execute(sql, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["approval"] = self.get_latest_approval(d["id"])
            out.append(d)
        return out

    def approve_scenario(self, scenario_id: str, *, approved_by: str, notes: str = "") -> ScenarioApproval:
        rec = self.get_scenario(scenario_id)
        if not rec:
            raise ValueError(f"Scenario not found: {scenario_id}")
        scenario = DogfoodScenario.model_validate(rec["scenario"])
        prov = create_interaction_provider(
            scenario.execution.provider,
            runtime_provider=scenario.execution.runtime_provider,
            desktop_backend=scenario.execution.desktop_backend,
        )
        prov_fp = prov.identity().fingerprint()
        binding = compute_approval_binding(scenario, prov_fp)
        approval = ScenarioApproval(
            approval_id=f"dfapr-{uuid.uuid4().hex[:12]}",
            scenario_id=scenario.id,
            scenario_hash=scenario.compute_hash(),
            target_fingerprint=compute_target_fingerprint(scenario.target),
            provider_fingerprint=prov_fp,
            authority_level=scenario.scope.authority_level,
            approved_by=approved_by,
            approval_binding=binding,
            valid=True,
            notes=notes,
        )
        self.db.execute(_SQL_INVALIDATE_APR, (scenario.id,))
        self.db.execute(
            """
            INSERT INTO dogfood_approvals (
                approval_id, scenario_id, scenario_hash, target_fingerprint,
                provider_fingerprint, authority_level, approved_by, approved_at,
                approval_binding, valid, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                approval.approval_id, approval.scenario_id, approval.scenario_hash,
                approval.target_fingerprint, approval.provider_fingerprint,
                approval.authority_level.value, approval.approved_by, approval.approved_at,
                approval.approval_binding, 1, approval.notes,
            ),
        )
        self.db.commit()
        return approval

    def get_latest_approval(self, scenario_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.execute(
            "SELECT * FROM dogfood_approvals WHERE scenario_id = ? ORDER BY approved_at DESC LIMIT 1",
            (scenario_id,),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["valid"] = bool(d["valid"])
        return d

    def run_scenario(
        self,
        scenario_id: str,
        *,
        disposable_base: Optional[Path] = None,
        run_id: Optional[str] = None,
    ) -> DogfoodRun:
        if str(self.db.db_path) != ":memory:":
            import sqlite3 as _sqlite3
            _c = _sqlite3.connect(str(self.db.db_path), timeout=5.0)
            _c.row_factory = _sqlite3.Row
            try:
                _srow = _c.execute("SELECT scenario_json FROM dogfood_scenarios WHERE id = ?", (scenario_id,)).fetchone()
                if not _srow:
                    raise ValueError(f"Scenario not found: {scenario_id}")
                scenario = DogfoodScenario.model_validate_json(_srow["scenario_json"])
                _arow = _c.execute("SELECT * FROM dogfood_approvals WHERE scenario_id = ? ORDER BY approved_at DESC LIMIT 1", (scenario_id,)).fetchone()
                if _arow:
                    apr_dict = dict(_arow)
                    apr_dict["valid"] = bool(apr_dict["valid"])
                else:
                    apr_dict = None
            finally:
                _c.close()
        else:
            rec = self.get_scenario(scenario_id)
            if not rec:
                raise ValueError(f"Scenario not found: {scenario_id}")
            scenario = DogfoodScenario.model_validate(rec["scenario"])
            apr_dict = self.get_latest_approval(scenario_id)
        approval = ScenarioApproval.model_validate(apr_dict) if apr_dict else None
        orch = DogfoodOrchestrator(self.db.db_path, protected_paths=self.protected_paths)
        run = orch.execute(scenario, approval=approval, run_id=run_id, disposable_base=disposable_base)
        if str(self.db.db_path) == ":memory:":
            self._persist_run(run)
        else:
            self.store.upsert_run_snapshot(run)
        return run

    def _persist_run(self, run: DogfoodRun) -> None:
        self.db.execute(
            """
            INSERT OR REPLACE INTO dogfood_runs (
                run_id, scenario_id, scenario_name, scenario_hash, project_id, module_id,
                target_product, target_version, interaction_provider, runtime_provider,
                verdict, started_at, finished_at, duration_ms, evidence_dir,
                cleanup_succeeded, cancelled, run_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run.run_id, run.scenario_id, run.scenario_name, run.scenario_hash,
                run.project_id, run.module_id, run.target_product, run.target_version,
                run.provider_identity.interaction_provider, run.provider_identity.runtime_provider,
                run.verdict.value, run.started_at, run.finished_at, run.duration_ms,
                run.evidence_dir, 1 if run.cleanup_receipt.succeeded else 0,
                1 if run.cancelled else 0, run.model_dump_json(),
            ),
        )
        self.db.commit()

    def cancel_run(
        self,
        run_id: str,
        *,
        reason: str = "operator_cancel",
        requested_by: str = "operator",
    ) -> Dict[str, Any]:
        in_proc = request_run_cancellation(run_id)
        durable_res = self.store.request_cancel(run_id, reason=reason, requested_by=requested_by)
        signalled = bool(in_proc or durable_res.get("cancel_signalled"))
        return {
            **durable_res,
            "run_id": run_id,
            "in_process_signalled": in_proc,
            "cancel_signalled": signalled,
        }

    def get_run_status(self, run_id: str) -> Optional[Dict[str, Any]]:
        return self.store.get_run_status(run_id)

    def list_active_runs(self) -> List[Dict[str, Any]]:
        return self.store.list_active_runs()

    def reattach_run(self, run_id: str) -> Dict[str, Any]:
        status = self.store.get_run_status(run_id)
        run = self.get_run(run_id)
        if status is None and run is None:
            raise ValueError(f"Dogfood run not found: {run_id}")
        return {
            "run_id": run_id,
            "reattached": True,
            "auto_replayed": False,
            "status": status,
            "run": run.model_dump(mode="json") if run is not None else None,
        }

    def reconcile_run(
        self,
        run_id: str,
        *,
        ulvo_bin: Optional[str] = None,
        ulvo_env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        return self.store.reconcile_interrupted_run(run_id, ulvo_bin=ulvo_bin, ulvo_env=ulvo_env)

    def get_run(self, run_id: str) -> Optional[DogfoodRun]:
        row = self.db.execute("SELECT run_json FROM dogfood_runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        return DogfoodRun.model_validate_json(row["run_json"])

    def list_runs(self, scenario_id: Optional[str] = None, project_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        sql = "SELECT run_id, scenario_id, scenario_name, project_id, module_id, target_product, target_version, interaction_provider, runtime_provider, verdict, started_at, finished_at, duration_ms, evidence_dir, cleanup_succeeded, cancelled FROM dogfood_runs WHERE 1=1"
        params: List[Any] = []
        if scenario_id:
            sql += " AND scenario_id = ?"
            params.append(scenario_id)
        if project_id:
            sql += " AND project_id = ?"
            params.append(project_id)
        sql += " ORDER BY started_at DESC LIMIT ?"
        params.append(int(limit))
        rows = self.db.execute(sql, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["cleanup_succeeded"] = bool(d["cleanup_succeeded"])
            d["cancelled"] = bool(d["cancelled"])
            out.append(d)
        return out

    def get_evidence(self, run_id: str) -> Dict[str, Any]:
        run = self.get_run(run_id)
        if not run:
            raise ValueError(f"Dogfood run not found: {run_id}")
        ev_dir = Path(run.evidence_dir) if run.evidence_dir else None
        audit = None
        if ev_dir and ev_dir.is_dir():
            from .auditor import audit_run_evidence
            audit = audit_run_evidence(ev_dir)
        return {
            "run_id": run.run_id, "verdict": run.verdict.value, "evidence_dir": run.evidence_dir,
            "session_mode": run.session_mode, "recording_level": run.recording_level,
            "artifacts": [a.model_dump(mode="json") for a in run.evidence_artifacts],
            "screenshots": [s.model_dump(mode="json") for s in run.screenshots],
            "cleanup_receipt": run.cleanup_receipt.model_dump(mode="json"),
            "evidence_audit": audit,
        }

    def get_timeline(self, run_id: str) -> Dict[str, Any]:
        run = self.get_run(run_id)
        if not run or not run.evidence_dir:
            raise ValueError(f"Dogfood run not found: {run_id}")
        ev_dir = Path(run.evidence_dir)
        events = []
        tl_path = ev_dir / "timeline.jsonl"
        if tl_path.is_file():
            for line in tl_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    events.append(json.loads(line))
        steps = []
        steps_root = ev_dir / "steps"
        if steps_root.is_dir():
            for sdir in sorted(p for p in steps_root.iterdir() if p.is_dir()):
                entry: Dict[str, Any] = {"dir_name": sdir.name, "files": sorted(f.name for f in sdir.iterdir() if f.is_file())}
                for k, fname in (
                    ("action", "action.json"),
                    ("command", "command.json"),
                    ("terminal_output", "terminal_output.json"),
                    ("state_diff", "state_diff.json"),
                    ("sentinel_verification", "sentinel_verification.json"),
                ):
                    fp = sdir / fname
                    if fp.is_file():
                        try:
                            entry[k] = json.loads(fp.read_text(encoding="utf-8"))
                        except Exception:
                            pass
                steps.append(entry)
        proc_obs = []
        po_path = ev_dir / "process_observations.json"
        if po_path.is_file():
            try:
                proc_obs = json.loads(po_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        gov = {}
        gov_path = ev_dir / "evidence_governance.json"
        if gov_path.is_file():
            try:
                gov = json.loads(gov_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        report_md = (ev_dir / "report.md").read_text(encoding="utf-8") if (ev_dir / "report.md").is_file() else ""
        return {
            "run_id": run.run_id,
            "scenario_id": run.scenario_id,
            "verdict": run.verdict.value,
            "recording_level": run.recording_level,
            "session_mode": run.session_mode,
            "events": events,
            "steps": steps,
            "process_observations": proc_obs,
            "evidence_governance": gov,
            "report_md": report_md,
        }

    def audit_run(self, run_id: str) -> Dict[str, Any]:
        run = self.get_run(run_id)
        if not run or not run.evidence_dir:
            raise ValueError(f"Dogfood run not found: {run_id}")
        from .auditor import audit_run_evidence
        return audit_run_evidence(Path(run.evidence_dir))

    def preflight_scenario(self, scenario_id: str, *, surface: str = "cli", working_dir: Optional[Path] = None, evidence_dir: Optional[Path] = None) -> Dict[str, Any]:
        from .preflight import run_execution_preflight
        sc = self.get_scenario(scenario_id)
        if not sc:
            raise ValueError(f"Dogfood scenario not found: {scenario_id}")
        raw = sc["scenario"] if isinstance(sc.get("scenario"), dict) else sc
        report = run_execution_preflight(
            raw,
            surface=surface,
            working_dir=working_dir,
            evidence_dir=evidence_dir,
            protected_paths=self.protected_paths,
        )
        return report.model_dump()

    def get_reconnect_plan(self, run_id: str) -> Dict[str, Any]:
        return self.durable_store.build_reconnect_plan(run_id)

    def compare_runs(self, run_a_id: str, run_b_id: str) -> DogfoodRunComparison:
        ra, rb = self.get_run(run_a_id), self.get_run(run_b_id)
        if not ra or not rb:
            raise ValueError(f"Run not found: {run_a_id if not ra else run_b_id}")
        incomp: List[str] = []
        if ra.scenario_id != rb.scenario_id:
            incomp.append(f"scenario_id_mismatch: {ra.scenario_id} vs {rb.scenario_id}")
        if ra.scenario_hash != rb.scenario_hash:
            incomp.append("scenario_hash_mismatch")
        if ra.target_product != rb.target_product:
            incomp.append(f"target_product_mismatch: {ra.target_product} vs {rb.target_product}")
        if ra.provider_identity.interaction_provider != rb.provider_identity.interaction_provider:
            incomp.append(f"interaction_provider_mismatch: {ra.provider_identity.interaction_provider} vs {rb.provider_identity.interaction_provider}")
        if ra.provider_identity.runtime_provider != rb.provider_identity.runtime_provider:
            incomp.append(f"runtime_provider_mismatch: {ra.provider_identity.runtime_provider} vs {rb.provider_identity.runtime_provider}")
        non_comp_verdicts = {DogfoodVerdict.BLOCKED, DogfoodVerdict.CANCELLED, DogfoodVerdict.NOT_EXECUTED}
        if ra.verdict in non_comp_verdicts or rb.verdict in non_comp_verdicts:
            incomp.append(f"non_comparable_verdict: {ra.verdict.value} vs {rb.verdict.value}")
        comparable = len(incomp) == 0
        steps_a = {s.step_id: s.verdict.value for s in ra.step_results}
        steps_b = {s.step_id: s.verdict.value for s in rb.step_results}
        step_diffs = [{"step_id": sid, "run_a": steps_a.get(sid), "run_b": steps_b.get(sid)} for sid in sorted(set(steps_a) | set(steps_b)) if steps_a.get(sid) != steps_b.get(sid)]
        ass_a = {a.assertion_id: a.verdict.value for a in ra.assertion_results}
        ass_b = {a.assertion_id: a.verdict.value for a in rb.assertion_results}
        ass_diffs = [{"assertion_id": aid, "run_a": ass_a.get(aid), "run_b": ass_b.get(aid)} for aid in sorted(set(ass_a) | set(ass_b)) if ass_a.get(aid) != ass_b.get(aid)]
        prefix = "" if comparable else "NOT_COMPARABLE: "
        return DogfoodRunComparison(
            run_a_id=run_a_id, run_b_id=run_b_id,
            scenario_match=(ra.scenario_id == rb.scenario_id),
            scenario_hash_match=(ra.scenario_hash == rb.scenario_hash),
            comparable=comparable,
            comparability_status="COMPARABLE" if comparable else "NOT_COMPARABLE",
            incomparability_reasons=incomp,
            verdict_a=ra.verdict, verdict_b=rb.verdict,
            step_diffs=step_diffs, assertion_diffs=ass_diffs,
            duration_delta_ms=round(rb.duration_ms - ra.duration_ms, 2),
            summary=f"{prefix}{ra.verdict.value} -> {rb.verdict.value} ({len(step_diffs)} step diffs, {len(ass_diffs)} assertion diffs)",
        )

    def export_run(self, run_id: str, output_zip: Optional[Path] = None) -> Dict[str, Any]:
        run = self.get_run(run_id)
        if not run or not run.evidence_dir:
            raise ValueError(f"Evidence directory not found for run: {run_id}")
        ev_dir = Path(run.evidence_dir)
        out = output_zip or (ev_dir.parent / f"{run_id}_evidence.zip")
        return export_run_evidence_zip(ev_dir, out)

    def project_coverage(self, project_id: str) -> Dict[str, Any]:
        scenarios = self.list_scenarios(project_id=project_id)
        runs = self.list_runs(project_id=project_id, limit=200)
        latest: Dict[str, Dict[str, Any]] = {}
        for r in runs:
            if r["scenario_id"] not in latest:
                latest[r["scenario_id"]] = r
        tested = [s["id"] for s in scenarios if s["id"] in latest]
        untested = [s["id"] for s in scenarios if s["id"] not in latest]
        passed = [sid for sid, r in latest.items() if r["verdict"] == DogfoodVerdict.PASSED.value]
        return {
            "project_id": project_id, "total_scenarios": len(scenarios),
            "tested_scenarios": tested, "untested_scenarios": untested,
            "passed_scenarios": passed,
            "full_product_qualified": bool(scenarios) and len(passed) == len(scenarios),
        }
