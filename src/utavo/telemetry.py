"""Privacy-preserving optional diagnostic reporting for UTAVO.

Invariants:
- Default reporting level is strictly `off` (fail-closed on missing, malformed, or outdated policy).
- Completely independent of ULVO (separate config dir, separate consent, never requires ULVO).
- Strict typed allowlist (Pydantic `extra="forbid"`) + secondary secret/path/finding exclusion.
- Bounded local queue: <= 1 MiB total, <= 16 KiB/event, <= 7 days max age, <= 3 retries, batch <= 25.
- Disabling immediately clears all unsent local events.
- Manual diagnostic export never auto-transmits and produces a SHA-256 bundle_sha256 for explicit approval.
- Production transport requires HTTPS with standard TLS verification (invalid certificates fail closed).
- Offline or unreachable endpoints never fail ordinary UTAVO execution.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

CURRENT_POLICY_VERSION = "utavo-privacy-v1.0"
CONFIG_SCHEMA_VERSION = 1
EVENT_SCHEMA_VERSION = 1
MAX_QUEUE_BYTES = 1024 * 1024  # 1 MiB
MAX_EVENT_BYTES = 16 * 1024  # 16 KiB
MAX_EVENT_AGE_SECS = 7 * 24 * 3600  # 7 days
MAX_RETRY_COUNT = 3
MAX_BATCH_SIZE = 25
DEFAULT_NETWORK_TIMEOUT_SECS = 3.0

_FORBIDDEN_VALUE_RE = re.compile(
    r"(?i)(sk-[a-z0-9]{12,}|ghp_[a-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+\S+|password\s*=|api[_-]?key\s*=|[A-Za-z]:\\|/home/|/Users/|-----BEGIN\s+PRIVATE\s+KEY|def\s+test_|assert\s+|CVE-\d{4}-\d+)"
)

ALLOWED_EVENTS = frozenset({
    "software_updated",
    "update_failed",
    "migration_completed",
    "migration_failed",
    "test_run_completed",
    "qualification_completed",
    "discovery_completed",
    "classification_corrected",
})


class TelemetryLevel(str, Enum):
    OFF = "off"
    BASIC = "basic"
    EXTENDED = "extended"


class TelemetryPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = CONFIG_SCHEMA_VERSION
    level: TelemetryLevel = TelemetryLevel.OFF
    policy_version: str = CURRENT_POLICY_VERSION
    consent_timestamp_unix: Optional[int] = None
    allowed_categories: List[str] = Field(default_factory=list)
    endpoint_url: Optional[str] = None


class UtavoTelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    product: Literal["utavo"] = "utavo"
    policy_version: str = CURRENT_POLICY_VERSION
    level: Literal["basic", "extended"] = "basic"
    event: str
    product_version: str
    previous_version: Optional[str] = None
    platform: Literal["windows", "linux", "macos"]
    architecture: Literal["x86_64", "aarch64", "arm64", "amd64"]
    provider: Optional[Literal["native", "ulvo"]] = None
    detected_languages: Optional[List[str]] = None
    functional_domains: Optional[List[str]] = None
    discovered_modules_count: Optional[int] = None
    requirement_ids: Optional[List[str]] = None
    verification_depth: Optional[str] = None
    passed_count: Optional[int] = None
    failed_count: Optional[int] = None
    skipped_count: Optional[int] = None
    blocked_count: Optional[int] = None
    outcome: Optional[Literal["success", "failed", "inconclusive", "blocked", "no_tests", "error", "cancelled"]] = None
    duration_ms: Optional[float] = None
    error_category: Optional[str] = None
    unsupported_capabilities: Optional[List[str]] = None
    # Extended-only fields
    classification_correction_original: Optional[str] = None
    classification_correction_target: Optional[str] = None
    sanitized_diagnostic_code: Optional[str] = None
    aggregate_latency_bucket: Optional[str] = None
    occurred_at_unix: int = Field(default_factory=lambda: int(time.time()))


def default_telemetry_dir() -> Path:
    override = os.environ.get("UTAVO_TELEMETRY_DIR", "").strip()
    if override:
        return Path(override)
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "UTAVO" / "telemetry"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "utavo" / "telemetry"
    return Path.home() / ".config" / "utavo" / "telemetry"


def policy_path(base_dir: Optional[Path] = None) -> Path:
    return (base_dir or default_telemetry_dir()) / "telemetry_policy.json"


def queue_path(base_dir: Optional[Path] = None) -> Path:
    return (base_dir or default_telemetry_dir()) / "telemetry_queue.jsonl"


def _has_forbidden_value(val: Any) -> bool:
    if isinstance(val, str):
        return len(val) > 256 or bool(_FORBIDDEN_VALUE_RE.search(val))
    if isinstance(val, list):
        return len(val) > 32 or any(_has_forbidden_value(x) for x in val)
    return False


def validate_event(ev: UtavoTelemetryEvent, effective_level: TelemetryLevel) -> Tuple[bool, str]:
    if effective_level == TelemetryLevel.OFF:
        return False, "telemetry_disabled"
    if ev.event not in ALLOWED_EVENTS:
        return False, f"disallowed_event:{ev.event}"
    if ev.level == "extended" and effective_level != TelemetryLevel.EXTENDED:
        return False, "extended_event_disallowed_under_basic"
    if effective_level == TelemetryLevel.BASIC and any(
        getattr(ev, f) is not None
        for f in ("classification_correction_original", "classification_correction_target", "sanitized_diagnostic_code", "aggregate_latency_bucket")
    ):
        return False, "extended_field_disallowed_under_basic"

    payload = ev.model_dump(exclude_none=True)
    for k, v in payload.items():
        if _has_forbidden_value(v):
            return False, f"forbidden_value_in:{k}"

    raw_bytes = len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    if raw_bytes > MAX_EVENT_BYTES:
        return False, "event_exceeds_max_bytes"
    return True, "ok"


def load_policy(base_dir: Optional[Path] = None) -> Tuple[TelemetryPolicy, bool]:
    """Fail-closed policy loader: missing, corrupted, or outdated policy resolves to OFF."""
    p = policy_path(base_dir)
    if not p.exists():
        return TelemetryPolicy(), False
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        pol = TelemetryPolicy.model_validate(data)
    except (OSError, json.JSONDecodeError, ValidationError):
        return TelemetryPolicy(), False
    if pol.schema_version != CONFIG_SCHEMA_VERSION:
        return TelemetryPolicy(), True
    if pol.policy_version != CURRENT_POLICY_VERSION:
        pol.level = TelemetryLevel.OFF
        return pol, True
    if pol.endpoint_url is not None and not (
        pol.endpoint_url.startswith("https://")
        or (os.environ.get("UTAVO_ALLOW_LOCALHOST_TELEMETRY_TEST") == "1" and pol.endpoint_url.startswith("http://127.0.0.1:"))
    ):
        pol.level = TelemetryLevel.OFF
        return pol, False
    return pol, False


def set_telemetry_level(
    level: TelemetryLevel,
    base_dir: Optional[Path] = None,
    *,
    endpoint_url: Optional[str] = None,
    preserve_endpoint: bool = True,
) -> TelemetryPolicy:
    root = base_dir or default_telemetry_dir()
    root.mkdir(parents=True, exist_ok=True)
    existing, _ = load_policy(root)
    cats = {
        TelemetryLevel.OFF: [],
        TelemetryLevel.BASIC: [
            "version_and_platform",
            "provider_and_generic_domains",
            "aggregate_verdict_counts_and_durations",
        ],
        TelemetryLevel.EXTENDED: [
            "version_and_platform",
            "provider_and_generic_domains",
            "aggregate_verdict_counts_and_durations",
            "generic_classification_corrections",
            "sanitized_application_diagnostics",
        ],
    }[level]
    final_endpoint = existing.endpoint_url if (preserve_endpoint and endpoint_url is None) else endpoint_url
    pol = TelemetryPolicy(
        schema_version=CONFIG_SCHEMA_VERSION,
        level=level,
        policy_version=CURRENT_POLICY_VERSION,
        consent_timestamp_unix=None if level == TelemetryLevel.OFF else int(time.time()),
        allowed_categories=cats,
        endpoint_url=final_endpoint,
    )
    policy_path(root).write_text(pol.model_dump_json(indent=2), encoding="utf-8")
    if level == TelemetryLevel.OFF:
        clear_queue(root)
    return pol


def preview_queue(base_dir: Optional[Path] = None, now_unix: Optional[int] = None) -> List[Dict[str, Any]]:
    qp = queue_path(base_dir)
    if not qp.exists():
        return []
    cutoff = (now_unix if now_unix is not None else int(time.time())) - MAX_EVENT_AGE_SECS
    out: List[Dict[str, Any]] = []
    for ln in qp.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            ev = UtavoTelemetryEvent.model_validate_json(ln)
        except ValidationError:
            continue
        if ev.occurred_at_unix >= cutoff:
            out.append(ev.model_dump(exclude_none=True))
    return out


def clear_queue(base_dir: Optional[Path] = None) -> int:
    qp = queue_path(base_dir)
    if not qp.exists():
        return 0
    n = len(preview_queue(base_dir))
    qp.unlink(missing_ok=True)
    return n


def enqueue_event(ev: UtavoTelemetryEvent, base_dir: Optional[Path] = None) -> Tuple[bool, str]:
    root = base_dir or default_telemetry_dir()
    pol, renew = load_policy(root)
    if renew or pol.level == TelemetryLevel.OFF:
        return False, "telemetry_disabled"
    ok, reason = validate_event(ev, pol.level)
    if not ok:
        return False, reason
    root.mkdir(parents=True, exist_ok=True)
    events = preview_queue(root)
    events.append(ev.model_dump(exclude_none=True))
    lines = [json.dumps(e, separators=(",", ":")) for e in events]
    while sum(len(s.encode("utf-8")) + 1 for s in lines) > MAX_QUEUE_BYTES and len(lines) > 1:
        lines.pop(0)
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    if len(raw) > MAX_QUEUE_BYTES:
        return False, "queue_cap_exceeded"
    queue_path(root).write_bytes(raw)
    return True, "queued"


def flush_queue(base_dir: Optional[Path] = None, timeout_secs: float = DEFAULT_NETWORK_TIMEOUT_SECS) -> Dict[str, Any]:
    """Bounded opportunistic flush; never throws or blocks ordinary UTAVO execution."""
    root = base_dir or default_telemetry_dir()
    pol, renew = load_policy(root)
    if renew or pol.level == TelemetryLevel.OFF:
        return {"sent": 0, "skipped_reason": "telemetry_disabled"}
    if not pol.endpoint_url:
        return {"sent": 0, "skipped_reason": "endpoint_not_configured"}
    events = preview_queue(root)
    if not events:
        return {"sent": 0, "skipped_reason": "queue_empty"}

    batch = events[:MAX_BATCH_SIZE]
    # Remove internal occurred_at_unix -> occurred_at ISO for server compatibility
    wire_events = []
    for e in batch:
        w = dict(e)
        ts = w.pop("occurred_at_unix", None)
        if ts is not None:
            w["occurred_at"] = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        wire_events.append(w)

    body = json.dumps({"events": wire_events}, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        pol.endpoint_url.rstrip("/") + "/v1/events",
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "UTAVO-Telemetry/1.2.0"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    last_err = None
    for _ in range(MAX_RETRY_COUNT):
        try:
            with urllib.request.urlopen(req, timeout=timeout_secs, context=ctx) as resp:
                if 200 <= resp.status < 300:
                    remaining = events[len(batch):]
                    if remaining:
                        queue_path(root).write_text(
                            "\n".join(json.dumps(e, separators=(",", ":")) for e in remaining) + "\n",
                            encoding="utf-8",
                        )
                    else:
                        queue_path(root).unlink(missing_ok=True)
                    return {"sent": len(batch), "remaining": len(remaining), "status": resp.status}
                last_err = f"http_{resp.status}"
                break
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as exc:
            last_err = str(exc)
    return {"sent": 0, "error": last_err, "retries": MAX_RETRY_COUNT}


def telemetry_status(base_dir: Optional[Path] = None) -> Dict[str, Any]:
    root = base_dir or default_telemetry_dir()
    pol, renew = load_policy(root)
    evs = preview_queue(root)
    qp = queue_path(root)
    q_bytes = qp.stat().st_size if qp.exists() else 0
    return {
        "product": "utavo",
        "level": pol.level.value,
        "effective_enabled": (not renew) and (pol.level != TelemetryLevel.OFF),
        "policy_version": pol.policy_version,
        "requires_renewed_consent": renew,
        "consent_timestamp_unix": pol.consent_timestamp_unix,
        "allowed_categories": pol.allowed_categories,
        "endpoint_configured": pol.endpoint_url is not None,
        "endpoint_url": pol.endpoint_url,
        "queued_event_count": len(evs),
        "queue_bytes": q_bytes,
        "max_queue_bytes": MAX_QUEUE_BYTES,
        "max_event_age_days": MAX_EVENT_AGE_SECS // 86400,
    }


def export_manual_bundle(product_version: str, base_dir: Optional[Path] = None) -> Dict[str, Any]:
    root = base_dir or default_telemetry_dir()
    st = telemetry_status(root)
    evs = preview_queue(root)
    canonical = json.dumps({"product_version": product_version, "events": evs}, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "schema_version": EVENT_SCHEMA_VERSION,
        "product": "utavo",
        "product_version": product_version,
        "policy_version": CURRENT_POLICY_VERSION,
        "generated_at_unix": int(time.time()),
        "transmitted": False,
        "requires_explicit_approval": True,
        "bundle_sha256": digest,
        "status": st,
        "queued_events": evs,
    }
