"""Minimal, zero-dependency loopback WebView2 CDP client (RFC-6455 WebSocket over 127.0.0.1)."""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


def find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def fetch_cdp_targets(port: int, timeout: float = 2.0) -> List[Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "UTAVO-Dogfood-CDP"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    return data if isinstance(data, list) else []


def wait_for_cdp_page_ws(
    port: int,
    timeout: float = 20.0,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            return None, None
        try:
            targets = fetch_cdp_targets(port, timeout=min(2.0, max(0.2, deadline - time.monotonic())))
            for t in targets:
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                    return str(t["webSocketDebuggerUrl"]), t
        except Exception:
            pass
        time.sleep(0.25)
    return None, None


class LoopbackCdpClient:
    """Strictly loopback-only RFC-6455 WebSocket client for scoped WebView2 CDP."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        parsed = urlparse(ws_url)
        if parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError(f"CDP client only permits loopback hosts, got {parsed.hostname!r}")
        self.ws_url = ws_url
        self.host = parsed.hostname
        self.port = parsed.port or 80
        self.path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._msg_id = 0
        self._closed = False
        self._connect()

    def _connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("CDP WebSocket handshake closed unexpectedly")
            buf += chunk
        header_block = buf.split(b"\r\n\r\n", 1)[0].decode("ascii", errors="replace")
        if " 101 " not in header_block.splitlines()[0]:
            sock.close()
            raise ConnectionError(f"CDP handshake failed: {header_block.splitlines()[0]}")
        self._sock = sock
        self._closed = False

    @property
    def is_closed(self) -> bool:
        return self._closed or self._sock is None

    def close(self) -> None:
        self._closed = True
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _require_open(self) -> socket.socket:
        if self._closed or self._sock is None:
            raise ConnectionError("CDP WebSocket is closed")
        return self._sock

    def _effective_timeout(
        self,
        timeout: Optional[float],
        budget: Optional[Any],
    ) -> float:
        eff = self.timeout if timeout is None else float(timeout)
        if budget is not None and hasattr(budget, "remaining"):
            rem = float(budget.remaining())
            if rem <= 0.0:
                raise TimeoutError("CDP operation exceeded DeadlineBudget")
            eff = min(eff, rem)
        if eff <= 0.0:
            raise TimeoutError("CDP operation timeout must be positive")
        return eff

    def _recv_exact(
        self,
        n: int,
        *,
        deadline: float,
        cancel_event: Optional[threading.Event] = None,
    ) -> bytes:
        sock = self._require_open()
        out = bytearray()
        while len(out) < n:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("CDP operation cancelled")
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Timed out reading from CDP WebSocket")
            slice_t = min(rem, 0.25) if cancel_event is not None else rem
            sock.settimeout(max(0.01, slice_t))
            try:
                chunk = sock.recv(n - len(out))
            except socket.timeout:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out reading from CDP WebSocket")
                continue
            except OSError as exc:
                self.close()
                raise ConnectionError(f"CDP WebSocket read error: {exc}") from exc
            if not chunk:
                self.close()
                raise ConnectionError("CDP WebSocket connection closed")
            out.extend(chunk)
        return bytes(out)

    def _send_text(self, text: str) -> None:
        sock = self._require_open()
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        try:
            sock.sendall(bytes(header) + masked)
        except OSError as exc:
            self.close()
            raise ConnectionError(f"CDP WebSocket send error: {exc}") from exc

    def _recv_frame(
        self,
        *,
        deadline: float,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[int, bytes]:
        b1, b2 = self._recv_exact(2, deadline=deadline, cancel_event=cancel_event)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2, deadline=deadline, cancel_event=cancel_event))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8, deadline=deadline, cancel_event=cancel_event))[0]
        mask = self._recv_exact(4, deadline=deadline, cancel_event=cancel_event) if masked else b""
        payload = self._recv_exact(length, deadline=deadline, cancel_event=cancel_event)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def send(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        *,
        budget: Optional[Any] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError(f"CDP {method} cancelled before send")
        sock = self._require_open()
        eff_timeout = self._effective_timeout(timeout, budget)
        deadline = time.monotonic() + eff_timeout
        sock.settimeout(eff_timeout)
        self._msg_id += 1
        req_id = self._msg_id
        self._send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
        while time.monotonic() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError(f"CDP {method} cancelled while waiting")
            opcode, payload = self._recv_frame(deadline=deadline, cancel_event=cancel_event)
            if opcode == 0x8:
                self.close()
                raise ConnectionError("CDP server closed WebSocket")
            if opcode == 0x9:
                # Pong
                try:
                    sock.sendall(bytes([0x8A, 0x80, 0, 0, 0, 0]))
                except OSError:
                    self.close()
                    raise ConnectionError("CDP WebSocket closed during pong")
                continue
            if opcode != 0x1:
                continue
            try:
                msg = json.loads(payload.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid CDP JSON response for {method}: {exc}") from exc
            if not isinstance(msg, dict):
                raise RuntimeError(f"Unexpected non-object CDP response for {method}")
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                res = msg.get("result", {})
                if not isinstance(res, dict):
                    raise RuntimeError(f"Invalid CDP result payload for {method}: {type(res).__name__}")
                return res
        raise TimeoutError(f"Timed out waiting for CDP response to {method}")

    def evaluate(
        self,
        expression: str,
        timeout: Optional[float] = None,
        *,
        budget: Optional[Any] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Any:
        """Evaluate JavaScript in the bound WebView2 page via Runtime.evaluate."""
        res = self.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            timeout=timeout,
            budget=budget,
            cancel_event=cancel_event,
        )
        if "exceptionDetails" in res:
            exc_details = res["exceptionDetails"]
            text = ""
            if isinstance(exc_details, dict):
                exc_obj = exc_details.get("exception")
                if isinstance(exc_obj, dict) and exc_obj.get("description"):
                    text = str(exc_obj["description"])
                else:
                    text = str(exc_details.get("text") or exc_details)
            else:
                text = str(exc_details)
            raise RuntimeError(f"JS exception: {text}")
        inner = res.get("result")
        if not isinstance(inner, dict):
            raise RuntimeError(f"Invalid Runtime.evaluate response: missing 'result' object")
        return inner.get("value")

    def eval_js(
        self,
        expression: str,
        timeout: Optional[float] = None,
        *,
        budget: Optional[Any] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Any:
        return self.evaluate(expression, timeout=timeout, budget=budget, cancel_event=cancel_event)

    def capture_screenshot_png(
        self,
        timeout: Optional[float] = None,
        *,
        budget: Optional[Any] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> bytes:
        res = self.send(
            "Page.captureScreenshot",
            {"format": "png"},
            timeout=timeout,
            budget=budget,
            cancel_event=cancel_event,
        )
        b64 = res.get("data", "")
        if not b64 or not isinstance(b64, str):
            raise RuntimeError("CDP Page.captureScreenshot returned empty data")
        return base64.b64decode(b64)
