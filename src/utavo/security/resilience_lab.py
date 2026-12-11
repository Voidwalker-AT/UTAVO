"""Loopback-only (127.0.0.1) Local Resilience Lab migrated from SecurityWorkbench.

Hard invariant:
- External, public, LAN, or non-127.0.0.1 targets are unconditionally rejected
  BEFORE any socket connection or HTTP request is initiated.
"""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import socketserver
import threading
import time
import urllib.error
import urllib.request
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field


class ResilienceMode(str, Enum):
    BASELINE = "BASELINE"
    BURST = "BURST"
    DEFENSE_COMPARISON = "DEFENSE_COMPARISON"


class ResilienceRunReport(BaseModel):
    mode: ResilienceMode
    target_url: str
    loopback_verified: bool = True
    requests_sent: int = 0
    status_counts: Dict[str, int] = Field(default_factory=dict)
    errors: int = 0
    avg_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    defense_comparison: Optional[Dict[str, Any]] = None
    notes: List[str] = Field(default_factory=list)


def validate_loopback_target(target_url: str) -> str:
    """Validate that target_url strictly targets 127.0.0.1 over http/https."""
    raw = (target_url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Loopback resilience lab requires http:// or https:// URL; got '{raw}'.")
    if parsed.hostname != "127.0.0.1":
        raise ValueError(
            f"Loopback resilience lab strictly permits 127.0.0.1 only; rejected host '{parsed.hostname}'."
        )
    if parsed.port is None or parsed.port <= 0 or parsed.port > 65535:
        raise ValueError(f"Loopback resilience lab requires an explicit valid port; got '{parsed.port}'.")
    return raw


class _EphemeralLoopbackServer:
    """UTAVO-owned ephemeral 127.0.0.1:0 HTTP server with optional rate-limit defense."""

    def __init__(self, rate_limit_per_window: Optional[int] = None) -> None:
        self._limit = rate_limit_per_window
        self._count = 0
        self._lock = threading.Lock()
        self._server: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.url: str = ""

    def __enter__(self) -> "_EphemeralLoopbackServer":
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with parent._lock:
                    parent._count += 1
                    cnt = parent._count
                if parent._limit is not None and cnt > parent._limit:
                    body = json.dumps({"status": "rate_limited", "count": cnt}).encode("utf-8")
                    self.send_response(429)
                else:
                    body = json.dumps({"status": "ok", "count": cnt}).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/health"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def _run_requests(url: str, total_requests: int, concurrency: int) -> Dict[str, Any]:
    validated = validate_loopback_target(url)
    latencies: List[float] = []
    status_counts: Dict[str, int] = {}
    errors = 0

    def _one(_: int) -> tuple[str, float, bool]:
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(validated, timeout=3.0) as resp:
                resp.read(256)
                code = str(resp.status)
                return code, (time.perf_counter() - t0) * 1000.0, False
        except urllib.error.HTTPError as he:
            return str(he.code), (time.perf_counter() - t0) * 1000.0, False
        except Exception:
            return "error", (time.perf_counter() - t0) * 1000.0, True

    workers = max(1, min(concurrency, 16))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for code, ms, is_err in ex.map(_one, range(total_requests)):
            status_counts[code] = status_counts.get(code, 0) + 1
            latencies.append(ms)
            if is_err:
                errors += 1

    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_idx = min(len(latencies) - 1, int(len(latencies) * 0.95)) if latencies else 0
    p95_ms = round(latencies[p95_idx], 2) if latencies else 0.0
    return {
        "requests_sent": total_requests,
        "status_counts": status_counts,
        "errors": errors,
        "avg_latency_ms": avg_ms,
        "p95_latency_ms": p95_ms,
    }


def run_loopback_resilience_lab(
    mode: ResilienceMode = ResilienceMode.BASELINE,
    target_url: Optional[str] = None,
    *,
    request_count: int = 12,
    concurrency: int = 4,
    approved: bool = False,
) -> ResilienceRunReport:
    """Execute a bounded loopback-only resilience lab run.

    Requires explicit `approved=True`. Rejects any non-127.0.0.1 target before
    any network socket is opened.
    """
    if not approved:
        raise PermissionError("Loopback resilience lab requires explicit approval (approved=True).")

    bounded_requests = max(1, min(int(request_count), 100))
    bounded_concurrency = max(1, min(int(concurrency), 16))

    if target_url is not None:
        validated = validate_loopback_target(target_url)
        metrics = _run_requests(validated, bounded_requests, bounded_concurrency)
        return ResilienceRunReport(
            mode=mode,
            target_url=validated,
            loopback_verified=True,
            requests_sent=metrics["requests_sent"],
            status_counts=metrics["status_counts"],
            errors=metrics["errors"],
            avg_latency_ms=metrics["avg_latency_ms"],
            p95_latency_ms=metrics["p95_latency_ms"],
            notes=["Executed against validated 127.0.0.1 loopback target."],
        )

    if mode == ResilienceMode.DEFENSE_COMPARISON:
        with _EphemeralLoopbackServer(rate_limit_per_window=None) as unprotected:
            unprot_metrics = _run_requests(unprotected.url, bounded_requests, bounded_concurrency)
        rate_cap = max(2, bounded_requests // 3)
        with _EphemeralLoopbackServer(rate_limit_per_window=rate_cap) as defended:
            def_metrics = _run_requests(defended.url, bounded_requests, bounded_concurrency)
        return ResilienceRunReport(
            mode=mode,
            target_url="http://127.0.0.1:<ephemeral>/health",
            loopback_verified=True,
            requests_sent=unprot_metrics["requests_sent"] + def_metrics["requests_sent"],
            status_counts=def_metrics["status_counts"],
            errors=unprot_metrics["errors"] + def_metrics["errors"],
            avg_latency_ms=def_metrics["avg_latency_ms"],
            p95_latency_ms=def_metrics["p95_latency_ms"],
            defense_comparison={
                "unprotected": unprot_metrics,
                "rate_limited": def_metrics,
                "rate_limit_cap": rate_cap,
                "throttled_429_count": def_metrics["status_counts"].get("429", 0),
            },
            notes=[
                "Executed ephemeral 127.0.0.1 unprotected vs rate-limited defense comparison.",
                "Ephemeral loopback servers were cleanly torn down.",
            ],
        )

    eff_conc = 1 if mode == ResilienceMode.BASELINE else bounded_concurrency
    with _EphemeralLoopbackServer(rate_limit_per_window=None) as srv:
        metrics = _run_requests(srv.url, bounded_requests, eff_conc)
        url_used = srv.url
    return ResilienceRunReport(
        mode=mode,
        target_url=url_used,
        loopback_verified=True,
        requests_sent=metrics["requests_sent"],
        status_counts=metrics["status_counts"],
        errors=metrics["errors"],
        avg_latency_ms=metrics["avg_latency_ms"],
        p95_latency_ms=metrics["p95_latency_ms"],
        notes=[f"Executed ephemeral 127.0.0.1 {mode.value} run and cleanly closed server."],
    )
