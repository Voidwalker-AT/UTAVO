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
        owner_pid=meta.get("owner_pid") or meta.get("pid"),
        hwnd=meta.get("hwnd"),
        process_executable=meta.get("executable"),
        target_executable_sha256=meta.get("target_executable_sha256"),
        process_creation_time=meta.get("process_creation_time"),
        window_id=str(meta.get("window_id")) if meta.get("window_id") is not None else None,
        window_title=meta.get("window_title"),
        window_bounds=meta.get("window_bounds"),
        client_bounds=meta.get("client_bounds"),
        dpi_scale=meta.get("dpi_scale"),
        occlusion_state=meta.get("occlusion_state"),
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
    if run.crash_events:
        artifacts.append(_write_json_artifact(evidence_dir, "crash_events.json", "crash_events", run.crash_events, redact=redact))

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


_FORBIDDEN_EXPORT_EXTENSIONS = frozenset({
    ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm",
    ".env", ".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks",
    ".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx", ".ckpt",
    ".exe", ".dll", ".pyd", ".so", ".dylib",
})

_ALLOWED_EXPORT_EXTENSIONS = frozenset({
    ".json", ".jsonl", ".txt", ".log", ".md",
    ".png", ".jpg", ".jpeg", ".webp", ".csv", ".xml", ".svg",
})

_SENSITIVE_NAME_TOKENS = (
    "secret", "credential", "password", "passwd", "token",
    "api_key", "apikey", "cookie", "id_rsa", "private_key", ".env",
)


def _is_reparse_or_escape(root: Path, candidate: Path) -> bool:
    try:
        if candidate.is_symlink():
            return True
        resolved_root = root.resolve()
        resolved_cand = candidate.resolve()
        resolved_cand.relative_to(resolved_root)
        # Also check intermediate parents inside evidence_dir
        cur = candidate.parent
        while cur != root and cur != cur.parent:
            if cur.is_symlink():
                return True
            cur = cur.parent
        return False
    except Exception:
        return True


def export_run_evidence_zip(
    evidence_dir: Path,
    output_zip: Path,
    *,
    expected_run_id: Optional[str] = None,
    approved_screenshot_scopes: Optional[set[str]] = None,
    max_member_bytes: int = 50_000_000,
) -> Dict[str, Any]:
    """Privacy-aware allowlist evidence ZIP export with EXPORT_OMISSIONS.json,
    SHA256SUMS.txt, and independent reopen CRC + SHA-256 verification (U-06)."""
    import hashlib

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    approved_scopes = (
        set(approved_screenshot_scopes)
        if approved_screenshot_scopes is not None
        else {"target_window", "webview2_content", "target_region"}
    )

    # Infer run_id and screenshot provenance map from run.json if present
    inferred_run_id = expected_run_id
    shot_meta_by_rel: Dict[str, Dict[str, Any]] = {}
    run_json_path = evidence_dir / "run.json"
    if run_json_path.is_file() and not _is_reparse_or_escape(evidence_dir, run_json_path):
        try:
            rj = json.loads(run_json_path.read_text(encoding="utf-8"))
            if isinstance(rj, dict):
                if not inferred_run_id and rj.get("run_id"):
                    inferred_run_id = str(rj["run_id"])
                for s in rj.get("screenshots") or []:
                    if isinstance(s, dict) and s.get("file_path"):
                        try:
                            srel = Path(s["file_path"]).resolve().relative_to(evidence_dir.resolve()).as_posix()
                            shot_meta_by_rel[srel] = s
                        except Exception:
                            shot_meta_by_rel[Path(s["file_path"]).name] = s
        except Exception:
            pass

    omissions: List[Dict[str, Any]] = []
    included_files: List[Tuple[Path, str]] = []

    for candidate in sorted(evidence_dir.rglob("*")):
        if candidate.is_dir():
            continue
        if candidate.name in {"SHA256SUMS.txt", "EXPORT_OMISSIONS.json"}:
            continue
        try:
            rel = candidate.relative_to(evidence_dir).as_posix()
        except Exception:
            continue

        if _is_reparse_or_escape(evidence_dir, candidate):
            omissions.append({"relative_path": rel, "reason": "symlink_or_path_escape"})
            continue

        name_lower = candidate.name.lower()
        suffix_lower = candidate.suffix.lower()
        if suffix_lower in _FORBIDDEN_EXPORT_EXTENSIONS or any(name_lower.endswith(ext) for ext in (".db-wal", ".db-shm")):
            omissions.append({"relative_path": rel, "reason": "forbidden_extension", "extension": suffix_lower})
            continue
        if any(tok in name_lower for tok in _SENSITIVE_NAME_TOKENS):
            omissions.append({"relative_path": rel, "reason": "sensitive_filename"})
            continue
        if suffix_lower not in _ALLOWED_EXPORT_EXTENSIONS:
            omissions.append({"relative_path": rel, "reason": "not_in_allowlist", "extension": suffix_lower})
            continue

        try:
            sz = candidate.stat().st_size
        except OSError:
            omissions.append({"relative_path": rel, "reason": "unreadable_file"})
            continue
        if sz > max_member_bytes:
            omissions.append({"relative_path": rel, "reason": "exceeds_max_member_bytes", "size_bytes": sz})
            continue

        # Check screenshot attribution & capture scope when metadata exists
        if suffix_lower in {".png", ".jpg", ".jpeg", ".webp"}:
            smeta = shot_meta_by_rel.get(rel) or shot_meta_by_rel.get(candidate.name)
            if smeta is not None:
                s_run_id = smeta.get("run_id")
                if inferred_run_id and s_run_id and str(s_run_id) != str(inferred_run_id):
                    omissions.append({"relative_path": rel, "reason": "wrong_run_attribution", "found_run_id": s_run_id})
                    continue
                s_scope = str(smeta.get("capture_scope") or "target_window")
                if s_scope not in approved_scopes:
                    omissions.append({"relative_path": rel, "reason": "unapproved_screenshot_scope", "capture_scope": s_scope})
                    continue

        included_files.append((candidate, rel))

    omissions_payload = {
        "schema_version": 1,
        "run_id": inferred_run_id,
        "exported_at": utc_now_iso(),
        "included_count": len(included_files),
        "omitted_count": len(omissions),
        "omissions": omissions,
    }
    omissions_bytes = (json.dumps(omissions_payload, indent=2, ensure_ascii=True) + "\n").encode("utf-8")

    manifest_lines: List[str] = []
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f, rel in included_files:
            digest = sha256_file(f) or ""
            manifest_lines.append(f"{digest}  {rel}")
            zf.write(f, arcname=rel)
        om_digest = hashlib.sha256(omissions_bytes).hexdigest()
        manifest_lines.append(f"{om_digest}  EXPORT_OMISSIONS.json")
        zf.writestr("EXPORT_OMISSIONS.json", omissions_bytes)
        zf.writestr("SHA256SUMS.txt", "\n".join(manifest_lines) + "\n")

    # Independent reopen + CRC + SHA-256 verification
    verified_entries = 0
    with zipfile.ZipFile(output_zip, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"Exported evidence ZIP failed CRC check on member {bad}")
        members = zf.namelist()
        sums_raw = zf.read("SHA256SUMS.txt").decode("utf-8")
        for line in sums_raw.splitlines():
            line = line.strip()
            if not line:
                continue
            expected_hex, member_name = line.split("  ", 1)
            actual_hex = hashlib.sha256(zf.read(member_name)).hexdigest()
            if actual_hex != expected_hex:
                raise RuntimeError(f"Exported evidence ZIP SHA-256 mismatch on member {member_name}")
            verified_entries += 1

    return {
        "zip_path": str(output_zip),
        "size_bytes": output_zip.stat().st_size,
        "member_count": len(members),
        "sha256": sha256_file(output_zip),
        "omissions": omissions,
        "omitted_count": len(omissions),
        "verified_sha256_entries": verified_entries,
    }
