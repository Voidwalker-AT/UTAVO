"""Consolidated verification reporting (JSON/Markdown/HTML) and self-verifying receipt bundle export (Milestone 9)."""

from __future__ import annotations

import hashlib
import html
import json
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from .project_service import ProjectService
from .qualification_service import QualificationService
from .verification_service import VerificationService


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReportingService:
    """Builds consolidated verification reports and self-verifying receipt ZIP bundles."""

    def __init__(
        self,
        project_service: ProjectService,
        qualification_service: QualificationService,
        verification_service: VerificationService,
    ):
        self.project_service = project_service
        self.qualification_service = qualification_service
        self.verification_service = verification_service

    def build_consolidated_report(self, run_id: UUID) -> Dict[str, Any]:
        vrun = self.verification_service.run_repo.get_by_id(run_id)
        if vrun is None:
            raise ValueError(f"Consolidated verification run not found: {run_id}")
        project = self.project_service.get_by_id(vrun.project_id)
        qrun = (
            self.qualification_service.run_repo.get_by_id(vrun.qualification_run_id)
            if vrun.qualification_run_id
            else None
        )

        req_rows: List[Dict[str, Any]] = []
        failures: List[Dict[str, Any]] = []
        if qrun is not None:
            for r in qrun.results:
                row = {
                    "requirement_id": r.requirement_id,
                    "level": r.level,
                    "mandatory": r.mandatory,
                    "adapter_type": r.adapter_type,
                    "check_kind": r.check_kind,
                    "verdict": r.verdict.value,
                    "exit_code": r.exit_code,
                    "duration_ms": round(r.duration_ms, 2),
                    "message": r.message,
                    "details": dict(r.details) if isinstance(r.details, dict) else {},
                }
                req_rows.append(row)
                if r.verdict.value != "passed":
                    failures.append(row)

        report = {
            "report_schema_version": "1.1",
            "generated_at": datetime.now().isoformat(),
            "project": {
                "id": str(project.id),
                "name": project.name,
                "path": str(project.path),
            },
            "run": {
                "run_id": str(vrun.id),
                "consolidated_plan_id": vrun.consolidated_plan_id,
                "policy": vrun.policy.value,
                "approved": vrun.approved,
                "seed": vrun.seed,
                "catalog_version": vrun.catalog_version,
                "catalog_hash": vrun.catalog_hash,
                "profile_ids": list(vrun.profile_ids),
                "overall_verdict": vrun.overall_verdict.value,
                "qualification_verdict": vrun.qualification_verdict.value,
                "l4_verdict": vrun.l4_verdict.value,
                "started_at": vrun.started_at.isoformat(),
                "finished_at": vrun.finished_at.isoformat(),
                "duration_ms": round(vrun.duration_ms, 2),
                "source_identity": dict(vrun.source_identity),
                "notes": vrun.notes,
            },
            "counts": {
                "total_requirements": len(req_rows),
                "passed": sum(1 for r in req_rows if r["verdict"] == "passed"),
                "failed": sum(1 for r in req_rows if r["verdict"] == "failed"),
                "blocked": sum(1 for r in req_rows if r["verdict"] == "blocked"),
                "other": sum(1 for r in req_rows if r["verdict"] not in ("passed", "failed", "blocked")),
            },
            "requirements": req_rows,
            "failures": failures,
            "evidence_dir": qrun.evidence_dir if qrun else None,
        }
        from .conclusions import build_universal_conclusion
        report["conclusion"] = build_universal_conclusion(report)
        return report

    def render_markdown(self, report: Dict[str, Any]) -> str:
        proj = report["project"]
        run = report["run"]
        cnt = report["counts"]
        lines = [
            f"# UTAVO Consolidated Verification Report: {proj['name']}",
            "",
            f"- **Run ID**: `{run['run_id']}`",
            f"- **Consolidated Plan ID**: `{run['consolidated_plan_id']}`",
            f"- **Overall Verdict**: `{run['overall_verdict']}`",
            f"- **Qualification Verdict**: `{run['qualification_verdict']}`",
            f"- **L4 Verdict**: `{run['l4_verdict']}`",
            f"- **Profiles**: {', '.join(run['profile_ids']) or 'none'}",
            f"- **Catalog**: `v{run['catalog_version']}` (`{run['catalog_hash'][:16]}`)",
            f"- **Counts**: {cnt['passed']} passed / {cnt['failed']} failed / {cnt['blocked']} blocked / {cnt['total_requirements']} total",
            "",
            "## Requirement Results",
            "",
            "| Requirement | Adapter | Verdict | Duration (ms) | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
        for r in report["requirements"]:
            msg = str(r["message"]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{r['requirement_id']}` | `{r['adapter_type']}` | `{r['verdict']}` | {r['duration_ms']} | {msg} |"
            )
        if report["failures"]:
            lines.extend(["", "## Failures & Non-Passing Items", ""])
            for f in report["failures"]:
                lines.append(f"- `{f['requirement_id']}` (`{f['verdict']}`): {f['message']}")
        return "\n".join(lines) + "\n"

    def render_html(self, report: Dict[str, Any]) -> str:
        proj = report["project"]
        run = report["run"]
        cnt = report["counts"]
        rows_html = []
        for r in report["requirements"]:
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(str(r['requirement_id']))}</code></td>"
                f"<td>{html.escape(str(r['adapter_type']))}</td>"
                f"<td><strong>{html.escape(str(r['verdict']))}</strong></td>"
                f"<td>{html.escape(str(r['duration_ms']))}</td>"
                f"<td>{html.escape(str(r['message']))}</td>"
                "</tr>"
            )
        return (
            "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
            f"<title>UTAVO Report — {html.escape(str(proj['name']))}</title>\n"
            "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}"
            "table{border-collapse:collapse;width:100%;margin-top:1rem}th,td{border:1px solid #ccc;padding:0.45rem;text-align:left}"
            "th{background:#f3f4f6}code{background:#f3f4f6;padding:0.1rem 0.25rem;border-radius:3px}</style>\n"
            "</head>\n<body>\n"
            f"<h1>UTAVO Consolidated Verification Report: {html.escape(str(proj['name']))}</h1>\n"
            f"<p><strong>Run ID:</strong> <code>{html.escape(str(run['run_id']))}</code> | "
            f"<strong>Overall Verdict:</strong> <code>{html.escape(str(run['overall_verdict']))}</code> | "
            f"<strong>Qualification:</strong> <code>{html.escape(str(run['qualification_verdict']))}</code></p>\n"
            f"<p><strong>Counts:</strong> {cnt['passed']} passed, {cnt['failed']} failed, {cnt['blocked']} blocked ({cnt['total_requirements']} total)</p>\n"
            "<table><thead><tr><th>Requirement</th><th>Adapter</th><th>Verdict</th><th>Duration (ms)</th><th>Message</th></tr></thead>\n"
            f"<tbody>{''.join(rows_html)}</tbody></table>\n"
            "</body>\n</html>\n"
        )

    def export_receipt_bundle(self, run_id: UUID, output_zip: Path) -> Dict[str, Any]:
        report = self.build_consolidated_report(run_id)
        md_text = self.render_markdown(report)
        html_text = self.render_html(report)
        json_bytes = json.dumps(report, indent=2).encode("utf-8")
        md_bytes = md_text.encode("utf-8")
        html_bytes = html_text.encode("utf-8")

        entries: Dict[str, bytes] = {
            "report.json": json_bytes,
            "report.md": md_bytes,
            "report.html": html_bytes,
        }

        ev_dir_str: Optional[str] = report.get("evidence_dir")
        if ev_dir_str:
            ev_dir = Path(ev_dir_str).resolve()
            if ev_dir.is_dir():
                for p in sorted(ev_dir.rglob("*")):
                    if p.is_file() and not p.is_symlink():
                        resolved_p = p.resolve()
                        if not resolved_p.is_relative_to(ev_dir):
                            continue
                        rel = str(resolved_p.relative_to(ev_dir)).replace("\\", "/")
                        entries[f"evidence/{rel}"] = resolved_p.read_bytes()

        manifest_lines = [
            f"{_sha256_bytes(data)}  {name}" for name, data in sorted(entries.items())
        ]
        manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")

        output_zip = Path(output_zip)
        output_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in sorted(entries.items()):
                zf.writestr(name, data)
            zf.writestr("SHA256SUMS.txt", manifest_bytes)

        outer_sha = _sha256_bytes(output_zip.read_bytes())
        return {
            "zip_path": str(output_zip),
            "zip_sha256": outer_sha,
            "entry_count": len(entries) + 1,
            "manifest_entries": len(entries),
        }

    @staticmethod
    def verify_receipt_bundle(zip_path: Path) -> Dict[str, Any]:
        mismatches: List[str] = []
        checked = 0
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
            if "SHA256SUMS.txt" not in names:
                return {"verified": False, "checked_entries": 0, "mismatches": ["Missing SHA256SUMS.txt"]}
            manifest_raw = zf.read("SHA256SUMS.txt").decode("utf-8")
            listed: set[str] = set()
            for line in manifest_raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                expected_hash, rel_name = line.split("  ", 1)
                listed.add(rel_name)
                if rel_name not in names:
                    mismatches.append(f"Missing entry: {rel_name}")
                    continue
                actual_hash = _sha256_bytes(zf.read(rel_name))
                checked += 1
                if actual_hash != expected_hash:
                    mismatches.append(f"Hash mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}")
            unlisted = (names - {"SHA256SUMS.txt"}) - listed
            for u in sorted(unlisted):
                mismatches.append(f"Unlisted file in archive: {u}")
        return {
            "verified": len(mismatches) == 0 and checked > 0,
            "checked_entries": checked,
            "mismatches": mismatches,
        }
