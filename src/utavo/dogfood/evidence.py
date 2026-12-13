"""Bounded evidence storage, screenshot provenance, and verified ZIP export."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    CleanupReceipt,
    DogfoodRun,
    DogfoodScenario,
    EvidenceArtifact,
    ScreenshotProvenance,
    utc_now_iso,
)
from .safety import redact_sensitive_text, sha256_file


def get_dogfood_storage_root(db_path: Path) -> Path:
    """Reuse the DB's parent directory (%LOCALAPPDATA%\\UTAVO for production, or disposable root for tests)."""
    if str(db_path) == ":memory:":
        base = Path.cwd() / ".utavo_memory_dogfood"
    else:
        base = db_path.parent / "dogfood"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_scenarios_dir(db_path: Path, target_id: str) -> Path:
    safe_target = "".join(c if c.isalnum() or c in "._-" else "_" for c in target_id)
    d = get_dogfood_storage_root(db_path) / "scenarios" / safe_target
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_run_evidence_dir(db_path: Path, run_id: str) -> Path:
    d = get_dogfood_storage_root(db_path) / "runs" / run_id
    (d / "screenshots").mkdir(parents=True, exist_ok=True)
    return d


def _write_json_artifact(evidence_dir: Path, filename: str, kind: str, payload: Any, redact: bool = True) -> EvidenceArtifact:
    path = evidence_dir / filename
    text = json.dumps(payload, indent=2, ensure_ascii=True, default=str)
    if redact:
        text = redact_sensitive_text(text)
    path.write_text(text, encoding="utf-8")
    return EvidenceArtifact(
        artifact_id=f"{kind}:{filename}",
        kind=kind,
        path=str(path),
        sha256=sha256_file(path) or "",
        size_bytes=path.stat().st_size,
    )


def record_screenshot_provenance(
    run_id: str,
    step_id: str,
    meta: Dict[str, Any],
    scenario_id: str = "",
) -> ScreenshotProvenance:
    return ScreenshotProvenance(
        artifact_id=f"screenshot:{step_id}",
        run_id=run_id,
        scenario_id=str(meta.get("scenario_id") or scenario_id),
        step_id=step_id,
        timestamp=utc_now_iso(),
        pid=meta.get("pid"),
        hwnd=meta.get("hwnd"),
        process_executable=meta.get("executable"),
        window_id=str(meta.get("window_id")) if meta.get("window_id") is not None else None,
        window_title=meta.get("window_title"),
        capture_method=str(meta.get("capture_method", "unknown")),
        capture_scope=str(meta.get("capture_scope", "target_window")),
        width=int(meta.get("width", 0) or 0),
        height=int(meta.get("height", 0) or 0),
        success=bool(meta.get("success", True)),
        degraded=bool(meta.get("degraded", False)),
        error=meta.get("error"),
        file_path=str(meta.get("file_path", "")),
        size_bytes=int(meta.get("size_bytes", 0)),
        sha256=str(meta.get("sha256", "")),
    )


def persist_run_evidence(
    evidence_dir: Path,
    scenario: DogfoodScenario,
    run: DogfoodRun,
    before_snapshot: Dict[str, Any],
    after_snapshot: Dict[str, Any],
) -> List[EvidenceArtifact]:
    redact = scenario.evidence.redact_secrets
    artifacts: List[EvidenceArtifact] = []
    artifacts.append(_write_json_artifact(evidence_dir, "scenario.json", "scenario", scenario.canonical_dict(), redact=redact))
    artifacts.append(
        _write_json_artifact(
            evidence_dir,
            "action_trace.json",
            "log",
            [s.model_dump(mode="json") for s in run.step_results],
            redact=redact,
        )
    )
    artifacts.append(
        _write_json_artifact(
            evidence_dir,
            "assertion_trace.json",
            "log",
            [a.model_dump(mode="json") for a in run.assertion_results],
            redact=redact,
        )
    )
    artifacts.append(
        _write_json_artifact(
            evidence_dir,
            "state_snapshots.json",
            "state_snapshot",
            {"before": before_snapshot, "after": after_snapshot},
            redact=redact,
        )
    )
    artifacts.append(
        _write_json_artifact(
            evidence_dir,
            "cleanup_receipt.json",
            "cleanup_receipt",
            run.cleanup_receipt.model_dump(mode="json"),
            redact=redact,
        )
    )

    for shot in run.screenshots:
        p = Path(shot.file_path)
        if p.is_file():
            artifacts.append(
                EvidenceArtifact(
                    artifact_id=shot.artifact_id,
                    kind="screenshot",
                    path=str(p),
                    sha256=shot.sha256,
                    size_bytes=shot.size_bytes,
                    metadata=shot.model_dump(mode="json"),
                )
            )

    run.evidence_artifacts = artifacts
    summary_art = _write_json_artifact(evidence_dir, "run.json", "run_summary", run.model_dump(mode="json"), redact=redact)
    artifacts.append(summary_art)
    run.evidence_artifacts = artifacts
    return artifacts


def export_run_evidence_zip(evidence_dir: Path, output_zip: Path) -> Dict[str, Any]:
    """Export all evidence files for a run into a ZIP with SHA256SUMS.txt and independently verify CRC."""
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    files = sorted([p for p in evidence_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt"])
    manifest_lines: List[str] = []
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            rel = f.relative_to(evidence_dir).as_posix()
            digest = sha256_file(f) or ""
            manifest_lines.append(f"{digest}  {rel}")
            zf.write(f, arcname=rel)
        zf.writestr("SHA256SUMS.txt", "\n".join(manifest_lines) + "\n")

    # Independent reopen + CRC check
    with zipfile.ZipFile(output_zip, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Exported evidence ZIP failed CRC check on member {bad}")
        members = zf.namelist()
    return {
        "zip_path": str(output_zip),
        "size_bytes": output_zip.stat().st_size,
        "member_count": len(members),
        "sha256": sha256_file(output_zip),
    }
