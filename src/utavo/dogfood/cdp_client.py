"""Minimal, zero-dependency loopback WebView2 CDP client (RFC-6455 WebSocket over 127.0.0.1)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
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


def wait_for_cdp_page_ws(port: int, timeout: float = 20.0) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            targets = fetch_cdp_targets(port, timeout=2.0)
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

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        out = bytearray()
        while len(out) < n:
            chunk = self._sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("CDP WebSocket connection closed")
            out.extend(chunk)
        return bytes(out)

    def _send_text(self, text: str) -> None:
        assert self._sock is not None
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
        self._sock.sendall(bytes(header) + masked)

    def _recv_frame(self) -> Tuple[int, bytes]:
        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        mask = self._recv_exact(4) if masked else b""
        payload = self._recv_exact(length)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def send(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        assert self._sock is not None
        if timeout is not None:
            self._sock.settimeout(timeout)
        self._msg_id += 1
        req_id = self._msg_id
        self._send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
        deadline = time.monotonic() + (timeout or self.timeout)
        while time.monotonic() < deadline:
            opcode, payload = self._recv_frame()
            if opcode == 0x8:
                raise ConnectionError("CDP server closed WebSocket")
            if opcode == 0x9:
                # Pong
                self._sock.sendall(bytes([0x8A, 0x80, 0, 0, 0, 0]))
                continue
            if opcode != 0x1:
                continue
            msg = json.loads(payload.decode("utf-8", errors="replace"))
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                return msg.get("result", {})
        raise TimeoutError(f"Timed out waiting for CDP response to {method}")

    def eval_js(self, expression: str, timeout: Optional[float] = None) -> Any:
        res = self.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def capture_screenshot_png(self, timeout: Optional[float] = None) -> bytes:
        res = self.send("Page.captureScreenshot", {"format": "png"}, timeout=timeout)
        b64 = res.get("data", "")
        if not b64:
            raise RuntimeError("CDP Page.captureScreenshot returned empty data")
        return base64.b64decode(b64)
