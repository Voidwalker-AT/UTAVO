"""Phase 29 (v1.2.0): Adversarial Privacy & Telemetry Safety Test Matrix (A-AJ)."""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from pydantic import ValidationError

from utavo.telemetry import (
    CURRENT_POLICY_VERSION,
    MAX_EVENT_AGE_SECS,
    MAX_QUEUE_BYTES,
    TelemetryLevel,
    TelemetryPolicy,
    UtavoTelemetryEvent,
    clear_queue,
    enqueue_event,
    export_manual_bundle,
    flush_queue,
    load_policy,
    policy_path,
    preview_queue,
    queue_path,
    set_telemetry_level,
    telemetry_status,
)


def _ev(**overrides):
    base = dict(
        schema_version=1,
        product="utavo",
        policy_version=CURRENT_POLICY_VERSION,
        level="basic",
        event="test_run_completed",
        product_version="1.2.0",
        platform="windows",
        architecture="x86_64",
        provider="native",
        passed_count=3,
        failed_count=0,
        skipped_count=0,
        blocked_count=0,
        outcome="success",
        duration_ms=45.0,
    )
    base.update(overrides)
    return UtavoTelemetryEvent(**base)


def test_a_b_c_fresh_default_off_no_queue_no_network(tmp_path: Path):
    st = telemetry_status(tmp_path)
    assert st["level"] == "off"
    assert st["effective_enabled"] is False
    ok, reason = enqueue_event(_ev(), tmp_path)
    assert not ok and reason == "telemetry_disabled"
    assert not queue_path(tmp_path).exists()
    res = flush_queue(tmp_path)
    assert res["sent"] == 0 and res["skipped_reason"] == "telemetry_disabled"


def test_d_e_f_g_h_strict_allowlist_and_rejection(tmp_path: Path):
    set_telemetry_level(TelemetryLevel.BASIC, tmp_path)
    ok, _ = enqueue_event(_ev(), tmp_path)
    assert ok

    # Extended field rejected under Basic
    ok_ext, reason = enqueue_event(_ev(sanitized_diagnostic_code="diag_1"), tmp_path)
    assert not ok_ext and "extended" in reason

    # Unknown field rejected by Pydantic extra="forbid"
    with pytest.raises(ValidationError):
        UtavoTelemetryEvent.model_validate({**_ev().model_dump(), "unknown_secret": "leak"})

    # Oversized field rejected
    ok_big, _ = enqueue_event(_ev(error_category="x" * 300), tmp_path)
    assert not ok_big

    # Extended mode allows documented extended fields
    set_telemetry_level(TelemetryLevel.EXTENDED, tmp_path)
    ok_e, _ = enqueue_event(
        _ev(level="extended", event="classification_corrected", classification_correction_original="cli", classification_correction_target="api"),
        tmp_path,
    )
    assert ok_e


def test_i_to_n_sensitive_data_exclusions(tmp_path: Path):
    set_telemetry_level(TelemetryLevel.EXTENDED, tmp_path)
    forbidden_samples = [
        "sk-1234567890abcdef1234",
        "password=supersecret",
        "C:\\Users\\alice\\private_repo",
        "/home/alice/secret_project",
        "def test_secret_logic(): pass",
        "CVE-2026-12345 critical finding",
    ]
    for sample in forbidden_samples:
        ok, reason = enqueue_event(_ev(error_category=sample), tmp_path)
        assert not ok and reason.startswith("forbidden_value_in"), f"Allowed forbidden sample: {sample}"


def test_o_p_q_r_s_t_consent_lifecycle_and_fail_closed(tmp_path: Path):
    set_telemetry_level(TelemetryLevel.BASIC, tmp_path)
    assert enqueue_event(_ev(), tmp_path)[0]
    assert len(preview_queue(tmp_path)) == 1

    # O & P: Disable clears queue & blocks future enqueue
    set_telemetry_level(TelemetryLevel.OFF, tmp_path)
    assert len(preview_queue(tmp_path)) == 0
    assert not queue_path(tmp_path).exists()
    assert not enqueue_event(_ev(), tmp_path)[0]

    # S: Outdated policy version requires renewed consent and fails closed
    old_pol = TelemetryPolicy(level=TelemetryLevel.BASIC, policy_version="utavo-privacy-v0.1", consent_timestamp_unix=10)
    policy_path(tmp_path).write_text(old_pol.model_dump_json(), encoding="utf-8")
    pol, renew = load_policy(tmp_path)
    assert pol.level == TelemetryLevel.OFF and renew is True

    # T: Corrupted consent JSON fails closed
    policy_path(tmp_path).write_text("{corrupt json", encoding="utf-8")
    pol2, _ = load_policy(tmp_path)
    assert pol2.level == TelemetryLevel.OFF


def test_u_w_x_y_z_offline_bounded_queue_expiry_and_manual_bundle(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("UTAVO_ALLOW_LOCALHOST_TELEMETRY_TEST", "1")
    set_telemetry_level(TelemetryLevel.BASIC, tmp_path, endpoint_url="http://127.0.0.1:1", preserve_endpoint=False)
    assert enqueue_event(_ev(), tmp_path)[0]
    # U & X: Offline endpoint does not raise and bounds retries
    res = flush_queue(tmp_path, timeout_secs=0.2)
    assert res["sent"] == 0 and res.get("retries") == 3

    # Y: Expired events (>7 days old) are excluded by preview
    old_ts = int(time.time()) - MAX_EVENT_AGE_SECS - 60
    assert enqueue_event(_ev(occurred_at_unix=old_ts), tmp_path)[0]
    evs = preview_queue(tmp_path)
    assert all(e["occurred_at_unix"] > old_ts for e in evs)

    # Z: Manual bundle never auto-transmits
    b = export_manual_bundle("1.2.0", tmp_path)
    assert b["transmitted"] is False
    assert b["requires_explicit_approval"] is True
    assert len(b["bundle_sha256"]) == 64


def test_real_local_http_transmission_when_opted_in(tmp_path: Path, monkeypatch):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(202)
            self.end_headers()
            self.wfile.write(b'{"accepted":1}')

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("UTAVO_ALLOW_LOCALHOST_TELEMETRY_TEST", "1")
        set_telemetry_level(TelemetryLevel.BASIC, tmp_path, endpoint_url=f"http://127.0.0.1:{port}", preserve_endpoint=False)
        assert enqueue_event(_ev(), tmp_path)[0]
        res = flush_queue(tmp_path, timeout_secs=2.0)
        assert res["sent"] == 1
        assert len(received) == 1 and received[0]["events"][0]["product"] == "utavo"
        assert len(preview_queue(tmp_path)) == 0
    finally:
        srv.shutdown()
        srv.server_close()
