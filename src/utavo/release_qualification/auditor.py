"""UTAVO v1.5.0 Phase 4 ? Independent Release Pipeline Disk Auditor, Binary Inspector & Evidence Exporter."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


def inspect_binary_architecture(path: Path) -> str:
    """Inspect actual PE (Windows) or ELF (Linux) binary header on disk to determine architecture."""
    if not path.exists() or not path.is_file():
        return "MISSING"
    try:
        data = path.read_bytes()[:4096]
    except Exception:
        return "UNREADABLE"
    if len(data) >= 64 and data[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 6 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            return {0x8664: "x64", 0x014C: "x86", 0xAA64: "arm64"}.get(machine, f"pe_0x{machine:04x}")
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        e_machine = struct.unpack_from("<H", data, 18)[0]
        return {62: "x64", 3: "x86", 183: "arm64"}.get(e_machine, f"elf_{e_machine}")
    return "NON_NATIVE_OR_SCRIPT"


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_iso(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def audit_release_run_from_disk(evidence_dir: Path) -> Dict[str, Any]:
    """Independently audit a release pipeline run purely from raw files on disk.

    Detects all 11 Phase 4 corruption / fabrication controls and emits separate
    behavior, environment, evidence, and cleanup verdicts.
    """
    violations: List[Dict[str, str]] = []
    evidence_dir = Path(evidence_dir)
    receipt_path = evidence_dir / "run_receipt.json"
    timeline_path = evidence_dir / "timeline.jsonl"

    if not receipt_path.exists():
        return {
            "audit_verdict": "VERIFIED_FAIL",
            "verdicts": {"behavior": "INCONCLUSIVE", "environment": "INCONCLUSIVE", "evidence": "VERIFIED_FAIL", "cleanup": "INCONCLUSIVE"},
            "violations": [{"code": "missing_run_receipt", "message": f"run_receipt.json not found in {evidence_dir}"}],
        }

    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    run_start_ts = _parse_iso(receipt.get("started_at"))
    run_end_ts = _parse_iso(receipt.get("finished_at"))
    if run_start_ts and run_end_ts and run_end_ts < run_start_ts:
        violations.append({"code": "invalid_timestamp_ordering", "message": "Run finished_at precedes started_at"})

    # Check timeline events for unresolved COMMAND_DISPATCHED and monotonic timestamps
    dispatched: set[str] = set()
    completed: set[str] = set()
    prev_ts: Optional[float] = None
    if not timeline_path.exists():
        violations.append({"code": "missing_timeline", "message": "timeline.jsonl missing"})
    else:
        for line in timeline_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError as exc:
                violations.append({"code": "corrupt_timeline_jsonl", "message": f"Corrupt timeline JSONL: {exc}"})
                continue
            ev_ts = _parse_iso(ev.get("timestamp"))
            if prev_ts is not None and ev_ts is not None and ev_ts < prev_ts - 0.001:
                violations.append({"code": "invalid_timestamp_ordering", "message": f"Non-monotonic timeline event at seq={ev.get('seq')}"})
            prev_ts = ev_ts
            sid = ev.get("stage_id") or ""
            if ev.get("event_type") == "RUN_STARTED":
                ev_ph = (ev.get("payload") or {}).get("plan_hash")
                if ev_ph and receipt.get("plan_hash") and ev_ph != receipt.get("plan_hash"):
                    violations.append({"code": "plan_hash_mismatch", "message": "run_receipt.json plan_hash does not match RUN_STARTED timeline event"})
            if ev.get("event_type") == "COMMAND_DISPATCHED":
                dispatched.add(sid)
            elif ev.get("event_type") in ("COMMAND_COMPLETED", "STAGE_CANCELLED", "STAGE_FAILED", "RUN_RECONCILED"):
                completed.add(sid)

    unresolved = dispatched - completed
    if unresolved:
        violations.append({"code": "unresolved_dispatched_action", "message": f"Dispatched stages never completed: {sorted(unresolved)}"})

    # Inspect stage receipts on disk
    planned_stages = receipt.get("planned_stage_ids") or []
    stage_receipts = receipt.get("stages") or []
    by_sid = {s.get("stage_id"): s for s in stage_receipts}

    behavior_ok = True
    env_ok = True
    env_blocked = False
    target_stage_failed = False
    target_stage_executed = False
    cleanup_ok = True

    for sid in planned_stages:
        st = by_sid.get(sid)
        if st is None:
            violations.append({"code": "missing_stage_receipt", "message": f"Planned stage {sid!r} missing from run_receipt.json"})
            continue
        stage_file = evidence_dir / "stages" / f"{sid}.json"
        if not stage_file.exists():
            violations.append({"code": "missing_stage_receipt", "message": f"Raw stage receipt file stages/{sid}.json missing"})
        else:
            try:
                raw_st = json.loads(stage_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                violations.append({"code": "corrupt_stage_receipt", "message": f"Corrupt stages/{sid}.json: {exc}"})
                raw_st = {}
            for lk in ("stdout_log", "stderr_log"):
                lp = raw_st.get(lk) or st.get(lk)
                if lp:
                    local_log = evidence_dir / "logs" / Path(str(lp)).name
                    if not local_log.exists():
                        violations.append({"code": "missing_stage_log", "message": f"Stage {sid!r} log {local_log.name} missing from evidence_dir/logs"})
            for art in raw_st.get("artifacts") or []:
                ap = Path(art["path"])
                if ap.exists() and art.get("sha256"):
                    if compute_file_sha256(ap).lower() != str(art["sha256"]).lower():
                        violations.append({"code": "incorrect_artifact_hash", "message": f"Stage file {sid}.json artifact {ap.name} SHA-256 mismatch on disk"})
        if st.get("status") == "BLOCKED_ENVIRONMENT" or st.get("failure_domain") == "ENVIRONMENT":
            env_blocked = True
            env_ok = False
            continue
        if st.get("status") == "BLOCKED":
            if not env_blocked:
                behavior_ok = False
            continue
        if st.get("adapter") != "builtin":
            target_stage_executed = True
        if st.get("status") != "PASSED":
            behavior_ok = False
            target_stage_failed = True
        # Contradictory process identity
        pid = st.get("pid")
        if st.get("status") in ("PASSED", "FAILED") and (pid is None or int(pid) <= 0):
            violations.append({"code": "contradictory_process_identity", "message": f"Stage {sid!r} claims execution without valid positive PID"})
        # Timestamp ordering
        s_ts = _parse_iso(st.get("started_at"))
        e_ts = _parse_iso(st.get("finished_at"))
        if s_ts and e_ts and e_ts < s_ts:
            violations.append({"code": "invalid_timestamp_ordering", "message": f"Stage {sid!r} finished_at precedes started_at"})
        # Fabricated success: exit_code != 0 or failed assertion while status == PASSED
        if st.get("status") == "PASSED" and st.get("exit_code") not in (0, None):
            violations.append({"code": "fabricated_success_status", "message": f"Stage {sid!r} marked PASSED with exit_code={st.get('exit_code')}"})
        req_assert_count = int(st.get("required_assertion_count", 0))
        assertions = st.get("assertions") or []
        if req_assert_count > len(assertions):
            violations.append({"code": "missing_required_assertion", "message": f"Stage {sid!r} expected {req_assert_count} assertions, recorded {len(assertions)}"})
        for a in assertions:
            if not a.get("passed"):
                behavior_ok = False
                if st.get("status") == "PASSED":
                    violations.append({"code": "fabricated_success_status", "message": f"Stage {sid!r} marked PASSED despite failed assertion {a.get('name')}"})

        # Verify produced artifacts independently on disk
        for art in st.get("artifacts") or []:
            ap = Path(art["path"])
            if not ap.exists():
                violations.append({"code": "missing_artifact", "message": f"Artifact {ap} missing on disk"})
                continue
            actual_sha = compute_file_sha256(ap)
            if art.get("sha256") and actual_sha.lower() != str(art["sha256"]).lower():
                violations.append({"code": "incorrect_artifact_hash", "message": f"Artifact {ap.name} SHA-256 mismatch on disk"})
            if s_ts and art.get("mtime_epoch") is not None and float(art["mtime_epoch"]) < s_ts - 1.0:
                violations.append({"code": "stale_artifact_before_build", "message": f"Artifact {ap.name} mtime precedes stage start"})

    # Cleanup receipt verification
    cleanup = receipt.get("cleanup_receipt")
    if not isinstance(cleanup, dict) or not cleanup.get("recorded"):
        cleanup_ok = False
        violations.append({"code": "missing_cleanup_receipt", "message": "Cleanup receipt missing from run_receipt.json"})
    elif not cleanup.get("succeeded") or cleanup.get("residual_pids"):
        cleanup_ok = False

    # External certification claim without receipt
    ext = receipt.get("external_certification") or {}
    if ext.get("claimed_certified") and not ext.get("external_receipt_path"):
        violations.append({"code": "missing_external_verification_receipt", "message": "External certification claimed without external receipt"})

    # Fabricated top-level PASSED when any stage failed
    if receipt.get("status") == "PASSED" and not behavior_ok:
        violations.append({"code": "fabricated_success_status", "message": "Run marked PASSED despite stage/assertion failure"})

    evidence_verdict = "VERIFIED_PASS" if not violations else "VERIFIED_FAIL"
    env_verdict = "BLOCKED_ENVIRONMENT" if env_blocked else ("VERIFIED_PASS" if env_ok else "VERIFIED_FAIL")
    if env_blocked and not target_stage_failed:
        behavior_verdict = "NOT_EXECUTED" if not target_stage_executed else "INCONCLUSIVE"
    else:
        behavior_verdict = "VERIFIED_PASS" if (behavior_ok and not violations and receipt.get("status") == "PASSED") else "VERIFIED_FAIL"
    cleanup_verdict = "VERIFIED_PASS" if cleanup_ok else "VERIFIED_FAIL"
    if env_blocked and not target_stage_failed and evidence_verdict == "VERIFIED_PASS" and cleanup_verdict == "VERIFIED_PASS":
        overall = "BLOCKED_ENVIRONMENT"
    elif all(v == "VERIFIED_PASS" for v in (behavior_verdict, env_verdict, evidence_verdict, cleanup_verdict)):
        overall = "VERIFIED_PASS"
    else:
        overall = "VERIFIED_FAIL"

    return {
        "audit_verdict": overall,
        "verdicts": {
            "behavior": behavior_verdict,
            "environment": env_verdict,
            "evidence": evidence_verdict,
            "cleanup": cleanup_verdict,
        },
        "violation_count": len(violations),
        "violations": violations,
    }


def export_run_evidence_zip(evidence_dir: Path, output_zip: Path) -> Dict[str, Any]:
    """Export a compact verified evidence ZIP with internal SHA256SUMS.txt."""
    evidence_dir = Path(evidence_dir)
    output_zip = Path(output_zip)
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    sha_lines: List[str] = []
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(evidence_dir.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(evidence_dir).as_posix()
            data = f.read_bytes()
            sha_lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
            zf.writestr(rel, data)
        zf.writestr("SHA256SUMS.txt", ("\n".join(sha_lines) + "\n").encode("utf-8"))
    with zipfile.ZipFile(output_zip, "r") as zf:
        bad = zf.testzip()
        count = len(zf.namelist())
    return {
        "zip_path": str(output_zip),
        "size_bytes": output_zip.stat().st_size,
        "entry_count": count,
        "crc_ok": bad is None,
        "sha256": compute_file_sha256(output_zip),
    }
