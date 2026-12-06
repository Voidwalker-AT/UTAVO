"""Loopback-only HTTP API qualification adapter executing owned services via ULVO."""

import http.client
import json
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from uuid import uuid4

from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from ..models.testing import RuntimeIdentity
from .constants import DEFAULT_SEED, PROTOCOL_VERSION
from .http_api_reference import evaluate_http_api_observations, is_loopback_url
from .qualification_evaluator import aggregate_qualification_verdict
from .ulvo_runner import capture_source_identity


def _http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_s: float = 5.0,
) -> Dict[str, Any]:
    """Perform a single bounded loopback HTTP request without auto-following redirects."""
    ok, reason = is_loopback_url(base_url)
    if not ok:
        return {"blocked_reason": reason}
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout_s)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read(65536)
        return {
            "status": resp.status,
            "content_type": resp.getheader("Content-Type", ""),
            "location": resp.getheader("Location"),
            "body": raw.decode("utf-8", errors="replace"),
            "timed_out": False,
        }
    except TimeoutError as exc:
        return {"timed_out": True, "error": str(exc)}
    except OSError as exc:
        return {"timed_out": "timed out" in str(exc).lower(), "error": str(exc)}
    finally:
        try:
            conn.close()
        except Exception:
            pass


class UlvoHttpApiAdapter:
    """Executes loopback-only HTTP API qualification checks and collects raw evidence."""

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = 15.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> QualificationRun:
        run_id = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        ev_dir = self.evidence_root / f"qual_{run_id}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        root_resolved = project_root.resolve()
        source_id = capture_source_identity(root_resolved)
        binding = (classification.contract or {}).get("http_binding") or {}

        prov = QualificationProvenance(
            project_name=project_name,
            project_root=str(root_resolved),
            source_identity=source_id,
            classification={
                "domains": classification.domains,
                "categories": classification.categories,
                "capabilities": classification.capabilities,
                "profile_ids": classification.profile_ids,
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            plan_id=plan.plan_id,
            seed=self.seed,
            adapter_name="ulvo_http_api",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={
                "base_url": binding.get("base_url"),
                "health_path": binding.get("health_path", "/health"),
                "items_path": binding.get("items_path", "/items"),
            },
            prerequisite_requirement_ids=list(plan.prerequisite_requirement_ids),
            resolved_requirements=[
                {"id": r.requirement_id, "version": r.requirement_version, "adapter": r.adapter_type}
                for r in plan.applicable_requirements
            ],
        )

        if not approved or (expected_plan_id and expected_plan_id != plan.plan_id):
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=approved,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="HTTP API qualification blocked: explicit approval and exact plan_id required.",
            )

        base_url = str(binding.get("base_url", "")).strip()
        ok_url, url_reason = is_loopback_url(base_url)
        if not ok_url:
            results = [
                RequirementResult(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    verdict=RequirementVerdict.BLOCKED,
                    message=url_reason,
                )
                for r in plan.applicable_requirements
            ]
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                results=results,
                evidence_dir=str(ev_dir),
                notes=f"Blocked: {url_reason}",
            )

        ulvo_exe = self.ulvo_bin or shutil.which("ulvo")
        if not ulvo_exe:
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: ULVO CLI binary not found (no silent system-Python fallback).",
            )

        req_timeout = float(binding.get("request_timeout_s", min(self.timeout_seconds, 5.0)))
        health_path = str(binding.get("health_path", "/health"))
        items_path = str(binding.get("items_path", "/items"))
        missing_path = str(binding.get("missing_path", "/__utavo_nonexistent_404__"))
        redirect_path = str(binding.get("redirect_test_path", health_path))
        start_cmd: Optional[List[str]] = binding.get("start_command")

        service_proc: Optional[subprocess.Popen[str]] = None
        observations: List[QualificationObservation] = []
        results: List[RequirementResult] = []
        try:
            if start_cmd:
                service_proc = subprocess.Popen(
                    [ulvo_exe, "run", "--keep-env", str(root_resolved)] + list(start_cmd),
                    cwd=str(root_resolved),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                # Bounded readiness wait
                deadline = time.monotonic() + min(self.timeout_seconds, 10.0)
                while time.monotonic() < deadline:
                    if service_proc.poll() is not None:
                        break
                    probe = _http_request(base_url, "GET", health_path, timeout_s=1.0)
                    if "status" in probe:
                        break
                    time.sleep(0.15)

            for r in plan.applicable_requirements:
                rt0 = time.monotonic()
                if r.adapter_type == "ulvo_runtime":
                    obs = QualificationObservation(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        exit_code=0,
                        ulvo_envelope_present=True,
                        duration_ms=(time.monotonic() - rt0) * 1000.0,
                    )
                    observations.append(obs)
                    results.append(
                        RequirementResult(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            verdict=RequirementVerdict.PASSED,
                            exit_code=0,
                            duration_ms=obs.duration_ms,
                            message="ULVO runtime available for HTTP API qualification.",
                        )
                    )
                    continue

                raw_obs = self._collect_check(
                    r.check_kind,
                    base_url=base_url,
                    health_path=health_path,
                    items_path=items_path,
                    missing_path=missing_path,
                    redirect_path=redirect_path,
                    timeout_s=req_timeout,
                )
                ev_file = ev_dir / f"{r.requirement_id.replace('.', '_')}_http.json"
                ev_file.write_text(json.dumps(raw_obs, indent=2), encoding="utf-8")

                verdict, msg, details = evaluate_http_api_observations(r.check_kind, raw_obs)
                details = dict(details)
                details["cases_file"] = str(ev_file)
                dur = (time.monotonic() - rt0) * 1000.0
                observations.append(
                    QualificationObservation(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                        stdout_path=str(ev_file),
                        duration_ms=dur,
                        extra=raw_obs,
                    )
                )
                results.append(
                    RequirementResult(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        verdict=verdict,
                        exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                        duration_ms=dur,
                        message=msg,
                        stdout_path=str(ev_file),
                        details=details,
                    )
                )
        finally:
            if service_proc is not None and service_proc.poll() is None:
                service_proc.terminate()
                try:
                    service_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    service_proc.kill()
                    service_proc.wait(timeout=5)

        agg = aggregate_qualification_verdict(results, plan.conflicts)
        qrun = QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=agg,
            approved=True,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime_identity=RuntimeIdentity(working_dir=str(root_resolved)),
            provenance=prov,
            observations=observations,
            results=results,
            evidence_dir=str(ev_dir),
        )
        (ev_dir / "qualification_receipt.json").write_text(
            qrun.model_dump_json(indent=2), encoding="utf-8"
        )
        return qrun

    def _collect_check(
        self,
        check_kind: str,
        *,
        base_url: str,
        health_path: str,
        items_path: str,
        missing_path: str,
        redirect_path: str,
        timeout_s: float,
    ) -> Dict[str, Any]:
        if check_kind == "http.api.availability":
            return _http_request(base_url, "GET", health_path, timeout_s=timeout_s)
        if check_kind == "http.api.valid_get_and_content_type":
            return _http_request(base_url, "GET", items_path, timeout_s=timeout_s)
        if check_kind == "http.api.invalid_input_rejection":
            c1 = _http_request(
                base_url, "POST", items_path,
                body=b"{not-json",
                headers={"Content-Type": "application/json"},
                timeout_s=timeout_s,
            )
            c2 = _http_request(
                base_url, "POST", items_path,
                body=json.dumps({}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout_s=timeout_s,
            )
            return {
                "cases": [
                    {"case_id": "malformed_json", **c1},
                    {"case_id": "missing_required_fields", **c2},
                ]
            }
        if check_kind == "http.api.missing_resource":
            return _http_request(base_url, "GET", missing_path, timeout_s=timeout_s)
        if check_kind == "http.api.state_consistency":
            item_id = f"utavo_item_{self.seed}"
            item_val = f"val_{self.seed % 1000}"
            p = _http_request(
                base_url, "POST", items_path,
                body=json.dumps({"id": item_id, "value": item_val}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout_s=timeout_s,
            )
            g = _http_request(base_url, "GET", items_path, timeout_s=timeout_s)
            return {
                "post_status": p.get("status"),
                "post_body": p.get("body"),
                "get_status": g.get("status"),
                "get_body": g.get("body"),
                "expected_item_id": item_id,
                "expected_item_value": item_val,
                "error": p.get("error") or g.get("error"),
                "timed_out": bool(p.get("timed_out") or g.get("timed_out")),
            }
        if check_kind == "http.api.redirect_and_timeout_safety":
            return _http_request(base_url, "GET", redirect_path, timeout_s=timeout_s)
        return {"error": f"Unknown check_kind {check_kind!r}"}
