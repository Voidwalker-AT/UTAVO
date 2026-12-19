"""Target-scoped, DPI-aware Windows desktop pointer input via Win32 SendInput (ctypes).

Selective architectural adaptation of Win32 SendInput virtual-screen normalization,
per-monitor DPI v2 initialization, dwExtraInfo event tagging, WindowFromPoint
ownership verification, and HeldState fail-closed cleanup from
https://github.com/walidboulanouar/freefall (commit 8fc22dd0255aebf05d1aa777dd2920ebdcdd472a, MIT).

Zero external native dependencies; uses Python stdlib ctypes against Windows user32/kernel32/shcore.
"""

from __future__ import annotations

import contextlib
import ctypes
import math
import os
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

UTAVO_INPUT_TAG = 0x55544156
INPUT_ORIGIN_UTAVO = "UTAVO_TEST_INPUT"
INPUT_ORIGIN_TARGET = "TARGET_APPLICATION_INPUT"
INPUT_ORIGIN_OPERATOR = "OPERATOR_INPUT"
INPUT_ORIGIN_UNKNOWN = "UNKNOWN_INPUT_ORIGIN"

SUPPORTED_COORDINATE_SPACES = frozenset({
    "window_relative",
    "client_relative",
    "physical_screen",
    "logical_display",
    "normalized_target",
})

INPUT_MOUSE = 0
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000
WHEEL_DELTA = 120

SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
SM_CMONITORS = 80
GA_ROOT = 2

WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
WM_QUIT = 0x0012
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_RBUTTONDOWN = 0x0204
WM_MBUTTONDOWN = 0x0207
WM_MOUSEWHEEL = 0x020A
WM_MOUSEHWHEEL = 0x020E

BUTTON_DOWN = {"left": MOUSEEVENTF_LEFTDOWN, "right": MOUSEEVENTF_RIGHTDOWN, "middle": MOUSEEVENTF_MIDDLEDOWN}
BUTTON_UP = {"left": MOUSEEVENTF_LEFTUP, "right": MOUSEEVENTF_RIGHTUP, "middle": MOUSEEVENTF_MIDDLEUP}
ULONG_PTR = ctypes.c_size_t
LRESULT = ctypes.c_ssize_t
DPI_AWARE_CONFIRMED = "DPI_AWARE_CONFIRMED"
ALREADY_DPI_AWARE = "ALREADY_DPI_AWARE"
DPI_AWARENESS_UNAVAILABLE = "DPI_AWARENESS_UNAVAILABLE"
DPI_AWARENESS_UNKNOWN = "DPI_AWARENESS_UNKNOWN"

_DPI_STATE: Optional[Dict[str, Any]] = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _query_current_dpi_awareness() -> Optional[int]:
    """Query actual Win32 thread/process DPI awareness (0=unaware, 1=system, 2=per-monitor)."""
    if sys.platform != "win32":
        return None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        get_ctx = getattr(user32, "GetThreadDpiAwarenessContext", None)
        get_aw = getattr(user32, "GetAwarenessFromDpiAwarenessContext", None)
        if get_ctx is not None and get_aw is not None:
            get_ctx.argtypes = []
            get_ctx.restype = ctypes.c_void_p
            get_aw.argtypes = [ctypes.c_void_p]
            get_aw.restype = ctypes.c_int
            ctx = get_ctx()
            if ctx:
                val = int(get_aw(ctx))
                if val in (0, 1, 2):
                    return val
    except Exception:
        pass
    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        val_c = ctypes.c_int(-1)
        if shcore.GetProcessDpiAwareness(0, ctypes.byref(val_c)) == 0:
            if int(val_c.value) in (0, 1, 2):
                return int(val_c.value)
    except Exception:
        pass
    return None


def get_dpi_awareness_status(*, force_refresh: bool = False) -> Dict[str, Any]:
    global _DPI_STATE
    if sys.platform != "win32":
        return {"aware": False, "status": DPI_AWARENESS_UNAVAILABLE, "level": None, "detail": "Non-Windows platform"}
    if _DPI_STATE is not None and not force_refresh:
        return dict(_DPI_STATE)
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        set_ctx = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if set_ctx is not None:
            set_ctx.argtypes = [ctypes.c_void_p]
            set_ctx.restype = wintypes.BOOL
            if set_ctx(ctypes.c_void_p(-4)):
                _DPI_STATE = {"aware": True, "status": DPI_AWARE_CONFIRMED, "level": 2, "detail": "Per-Monitor DPI Aware v2 confirmed via SetProcessDpiAwarenessContext"}
                return dict(_DPI_STATE)
    except Exception:
        pass
    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        if shcore.SetProcessDpiAwareness(2) == 0:
            _DPI_STATE = {"aware": True, "status": DPI_AWARE_CONFIRMED, "level": 2, "detail": "Per-Monitor DPI Aware confirmed via SetProcessDpiAwareness"}
            return dict(_DPI_STATE)
    except Exception:
        pass
    level = _query_current_dpi_awareness()
    if level is not None and level >= 1:
        _DPI_STATE = {"aware": True, "status": ALREADY_DPI_AWARE, "level": level, "detail": f"Process already DPI-aware (level={level})"}
        return dict(_DPI_STATE)
    if level == 0:
        _DPI_STATE = {"aware": False, "status": DPI_AWARENESS_UNAVAILABLE, "level": 0, "detail": "DPI awareness APIs failed and process remains DPI-unaware (level=0)"}
        return dict(_DPI_STATE)
    _DPI_STATE = {"aware": False, "status": DPI_AWARENESS_UNKNOWN, "level": None, "detail": "DPI awareness APIs failed and current awareness could not be queried"}
    return dict(_DPI_STATE)


def ensure_dpi_aware() -> bool:
    return bool(get_dpi_awareness_status()["aware"])


if sys.platform == "win32":
    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class HARDWAREINPUT(ctypes.Structure):
        _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]

    class _INPUTUNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]

    class INPUT(ctypes.Structure):
        _anonymous_ = ("u",)
        _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]

    class KBDLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class MSLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [("pt", wintypes.POINT), ("mouseData", wintypes.DWORD), ("flags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)


def normalize_virtual_screen_absolute(x: float, y: float, vleft: int, vtop: int, vwidth: int, vheight: int) -> Tuple[int, int]:
    def _axis(val: float, origin: int, span: int) -> int:
        if span <= 1:
            return 0
        scaled = round((val - origin) * 65535.0 / float(span - 1))
        return max(0, min(65535, int(scaled)))
    return _axis(x, vleft, vwidth), _axis(y, vtop, vheight)


@dataclass
class HeldInputState:
    buttons: List[str] = field(default_factory=list)
    keys: List[int] = field(default_factory=list)

    def mark_button_down(self, button: str) -> None:
        if button not in self.buttons:
            self.buttons.append(button)

    def mark_button_up(self, button: str) -> None:
        if button in self.buttons:
            self.buttons.remove(button)

    def snapshot(self) -> Dict[str, Any]:
        return {"held_buttons": list(self.buttons), "held_keys": list(self.keys), "clean": (not self.buttons and not self.keys)}


class OperatorInterruptMonitor:
    def __init__(self, *, tag: int = UTAVO_INPUT_TAG, ignore_mouse_move: bool = True) -> None:
        self.tag = int(tag)
        self.ignore_mouse_move = bool(ignore_mouse_move)
        self.interrupted = False
        self.interrupt_reason: Optional[str] = None
        self.interrupt_origin: str = INPUT_ORIGIN_UNKNOWN
        self.error: Optional[str] = None
        self._hook_thread_id: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._start_count = 0
        self._suppress_injected_uia_depth = 0

    @contextlib.contextmanager
    def suppress_injected_uia_input(self):
        with self._lock:
            self._suppress_injected_uia_depth += 1
        try:
            yield
        finally:
            with self._lock:
                self._suppress_injected_uia_depth = max(0, self._suppress_injected_uia_depth - 1)

    def is_ready(self) -> bool:
        return bool(
            self.error is None
            and self._hook_thread_id is not None
            and self._thread is not None
            and self._thread.is_alive()
        )

    def status(self) -> Dict[str, Any]:
        return {
            "active": bool(self._thread is not None and self._thread.is_alive()),
            "ready": self.is_ready(),
            "unavailable_reason": self.error,
            "interrupted": bool(self.interrupted),
            "interrupt_reason": self.interrupt_reason,
            "start_count": int(self._start_count),
        }

    def start(self, timeout: float = 1.0) -> bool:
        if sys.platform != "win32":
            self.error = "OperatorInterruptMonitor requires Windows"
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive() and self._hook_thread_id is not None:
                return self.is_ready()
            self._ready.clear()
            self.error = None
            self._hook_thread_id = None
            self._start_count += 1
            self._thread = threading.Thread(target=self._run, daemon=True, name="utavo-operator-monitor")
            self._thread.start()
        self._ready.wait(timeout=timeout)
        if not self._ready.is_set() and self.error is None:
            self.error = "OperatorInterruptMonitor hook thread timed out before readiness"
        return self.is_ready()

    def stop(self) -> None:
        with self._lock:
            tid = self._hook_thread_id
            thr = self._thread
            self._hook_thread_id = None
            self._thread = None
        if sys.platform != "win32" or not tid:
            return
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostThreadMessageW.restype = wintypes.BOOL
            user32.PostThreadMessageW(int(tid), WM_QUIT, 0, 0)
        except Exception:
            pass
        if thr is not None and thr.is_alive() and thr is not threading.current_thread():
            thr.join(timeout=1.5)

    def _run(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
        user32.SetWindowsHookExW.restype = wintypes.HANDLE
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HANDLE]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL
        user32.CallNextHookEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        user32.CallNextHookEx.restype = LRESULT
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = ctypes.c_int
        user32.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
        user32.PeekMessageW.restype = wintypes.BOOL
        kernel32.GetCurrentThreadId.argtypes = []
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HANDLE
        msg = wintypes.MSG()
        user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)

        def _kb_proc(n_code, wparam, lparam):
            if n_code >= 0 and int(wparam) in (WM_KEYDOWN, WM_SYSKEYDOWN):
                try:
                    info = KBDLLHOOKSTRUCT.from_address(int(lparam))
                    is_injected = bool(int(info.flags) & 0x10)
                    if int(info.dwExtraInfo) != self.tag and not (is_injected and self._suppress_injected_uia_depth > 0):
                        self.interrupted = True
                        self.interrupt_origin = INPUT_ORIGIN_OPERATOR
                        self.interrupt_reason = f"Operator keyboard input detected (vk=0x{int(info.vkCode):02x})"
                except Exception:
                    pass
            return user32.CallNextHookEx(None, n_code, wparam, lparam)

        def _ms_proc(n_code, wparam, lparam):
            if n_code >= 0:
                wp = int(wparam)
                watch = (WM_LBUTTONDOWN, WM_RBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEWHEEL, WM_MOUSEHWHEEL)
                if not self.ignore_mouse_move:
                    watch = watch + (WM_MOUSEMOVE,)
                if wp in watch:
                    try:
                        info = MSLLHOOKSTRUCT.from_address(int(lparam))
                        is_injected = bool(int(info.flags) & 0x01)
                        if int(info.dwExtraInfo) != self.tag and not (is_injected and self._suppress_injected_uia_depth > 0):
                            self.interrupted = True
                            self.interrupt_origin = INPUT_ORIGIN_OPERATOR
                            self.interrupt_reason = f"Operator pointer input detected (msg=0x{wp:04x})"
                    except Exception:
                        pass
            return user32.CallNextHookEx(None, n_code, wparam, lparam)

        kb_cb, ms_cb = HOOKPROC(_kb_proc), HOOKPROC(_ms_proc)
        hmod = kernel32.GetModuleHandleW(None)
        hk_kb = user32.SetWindowsHookExW(WH_KEYBOARD_LL, kb_cb, hmod, 0)
        if not hk_kb:
            self.error = f"SetWindowsHookExW(WH_KEYBOARD_LL) failed: {ctypes.get_last_error()}"
            self._ready.set()
            return
        hk_ms = user32.SetWindowsHookExW(WH_MOUSE_LL, ms_cb, hmod, 0)
        if not hk_ms:
            err = ctypes.get_last_error()
            user32.UnhookWindowsHookEx(hk_kb)
            self.error = f"SetWindowsHookExW(WH_MOUSE_LL) failed: {err}"
            self._ready.set()
            return
        self._hook_thread_id = int(kernel32.GetCurrentThreadId())
        self._ready.set()
        try:
            while True:
                if user32.GetMessageW(ctypes.byref(msg), None, 0, 0) <= 0:
                    break
        finally:
            user32.UnhookWindowsHookEx(hk_kb)
            user32.UnhookWindowsHookEx(hk_ms)
            self._hook_thread_id = None


class WindowsPointerController:
    """Target-scoped, DPI-aware Windows desktop pointer controller using Win32 SendInput."""

    def __init__(self, *, tag: int = UTAVO_INPUT_TAG) -> None:
        self.tag = int(tag)
        self.held = HeldInputState()
        self._user32 = None
        if sys.platform == "win32":
            ensure_dpi_aware()
            u = ctypes.WinDLL("user32", use_last_error=True)
            u.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
            u.SendInput.restype = wintypes.UINT
            u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
            u.GetCursorPos.restype = wintypes.BOOL
            u.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
            u.GetWindowRect.restype = wintypes.BOOL
            u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
            u.GetClientRect.restype = wintypes.BOOL
            u.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
            u.ClientToScreen.restype = wintypes.BOOL
            u.IsWindow.argtypes = [wintypes.HWND]
            u.IsWindow.restype = wintypes.BOOL
            u.IsWindowVisible.argtypes = [wintypes.HWND]
            u.IsWindowVisible.restype = wintypes.BOOL
            u.GetForegroundWindow.argtypes = []
            u.GetForegroundWindow.restype = wintypes.HWND
            u.WindowFromPoint.argtypes = [wintypes.POINT]
            u.WindowFromPoint.restype = wintypes.HWND
            u.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            u.GetAncestor.restype = wintypes.HWND
            u.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            u.GetWindowThreadProcessId.restype = wintypes.DWORD
            u.GetWindowTextLengthW.argtypes = [wintypes.HWND]
            u.GetWindowTextLengthW.restype = ctypes.c_int
            u.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
            u.GetWindowTextW.restype = ctypes.c_int
            u.GetSystemMetrics.argtypes = [ctypes.c_int]
            u.GetSystemMetrics.restype = ctypes.c_int
            if hasattr(u, "GetDpiForWindow"):
                u.GetDpiForWindow.argtypes = [wintypes.HWND]
                u.GetDpiForWindow.restype = wintypes.UINT
            self._user32 = u

    def _require_win32(self) -> Any:
        if sys.platform != "win32" or self._user32 is None:
            raise RuntimeError("WindowsPointerController requires Windows")
        return self._user32

    def get_virtual_screen(self) -> Dict[str, int]:
        u = self._require_win32()
        return {
            "left": int(u.GetSystemMetrics(SM_XVIRTUALSCREEN)),
            "top": int(u.GetSystemMetrics(SM_YVIRTUALSCREEN)),
            "width": int(u.GetSystemMetrics(SM_CXVIRTUALSCREEN)),
            "height": int(u.GetSystemMetrics(SM_CYVIRTUALSCREEN)),
            "monitor_count": int(u.GetSystemMetrics(SM_CMONITORS)),
        }

    def get_cursor_pos(self) -> Dict[str, int]:
        u = self._require_win32()
        pt = wintypes.POINT()
        if not u.GetCursorPos(ctypes.byref(pt)):
            raise OSError(ctypes.get_last_error(), "GetCursorPos failed")
        return {"x": int(pt.x), "y": int(pt.y)}

    def get_window_pid(self, hwnd: int) -> int:
        u = self._require_win32()
        pid = wintypes.DWORD(0)
        u.GetWindowThreadProcessId(wintypes.HWND(int(hwnd)), ctypes.byref(pid))
        return int(pid.value)

    def get_window_title(self, hwnd: int) -> str:
        u = self._require_win32()
        ln = int(u.GetWindowTextLengthW(wintypes.HWND(int(hwnd))))
        if ln <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(ln + 1)
        u.GetWindowTextW(wintypes.HWND(int(hwnd)), buf, ln + 1)
        return buf.value

    def get_window_dpi_scale(self, hwnd: int) -> Tuple[int, float]:
        u = self._require_win32()
        dpi = 96
        if hasattr(u, "GetDpiForWindow") and hwnd:
            try:
                val = int(u.GetDpiForWindow(wintypes.HWND(int(hwnd))))
                if val > 0:
                    dpi = val
            except Exception:
                dpi = 96
        return dpi, round(dpi / 96.0, 4)

    def get_window_geometry(self, hwnd: int) -> Dict[str, Any]:
        u = self._require_win32()
        h = wintypes.HWND(int(hwnd))
        if not u.IsWindow(h):
            raise ValueError(f"Target HWND {hwnd} is no longer a valid window")
        wrect = wintypes.RECT()
        if not u.GetWindowRect(h, ctypes.byref(wrect)):
            raise OSError(ctypes.get_last_error(), f"GetWindowRect failed for hwnd={hwnd}")
        crect = wintypes.RECT()
        c_ok = bool(u.GetClientRect(h, ctypes.byref(crect)))
        origin = wintypes.POINT(0, 0)
        if c_ok:
            u.ClientToScreen(h, ctypes.byref(origin))
        dpi, scale = self.get_window_dpi_scale(hwnd)
        vs = self.get_virtual_screen()
        win_box = {"left": int(wrect.left), "top": int(wrect.top), "right": int(wrect.right), "bottom": int(wrect.bottom), "width": int(wrect.right - wrect.left), "height": int(wrect.bottom - wrect.top)}
        client_box = {"left": int(origin.x), "top": int(origin.y), "right": int(origin.x + (crect.right - crect.left)), "bottom": int(origin.y + (crect.bottom - crect.top)), "width": int(crect.right - crect.left), "height": int(crect.bottom - crect.top)} if c_ok else dict(win_box)
        partially_offscreen = (win_box["left"] < vs["left"] or win_box["top"] < vs["top"] or win_box["right"] > vs["left"] + vs["width"] or win_box["bottom"] > vs["top"] + vs["height"])
        return {"hwnd": int(hwnd), "pid": self.get_window_pid(hwnd), "title": self.get_window_title(hwnd), "visible": bool(u.IsWindowVisible(h)), "window_rect": win_box, "client_rect": client_box, "dpi": dpi, "display_scale": scale, "virtual_screen": vs, "partially_offscreen": partially_offscreen}

    def resolve_coordinates(self, *, hwnd: int, x: float, y: float, coordinate_space: str = "client_relative", use_client_area: bool = True) -> Tuple[int, int, Dict[str, Any]]:
        if coordinate_space not in SUPPORTED_COORDINATE_SPACES:
            raise ValueError(f"Unsupported coordinate_space {coordinate_space!r}; supported={sorted(SUPPORTED_COORDINATE_SPACES)}")
        geom = self.get_window_geometry(hwnd)
        wbox, cbox, scale = geom["window_rect"], geom["client_rect"], float(geom["display_scale"])
        if coordinate_space == "window_relative":
            px, py = int(round(wbox["left"] + float(x))), int(round(wbox["top"] + float(y)))
        elif coordinate_space == "client_relative":
            px, py = int(round(cbox["left"] + float(x))), int(round(cbox["top"] + float(y)))
        elif coordinate_space == "physical_screen":
            px, py = int(round(float(x))), int(round(float(y)))
        elif coordinate_space == "logical_display":
            dpi_st = get_dpi_awareness_status()
            if not dpi_st["aware"]:
                raise ValueError(f"Cannot safely perform logical_display coordinate transform: {dpi_st['status']} ({dpi_st['detail']})")
            px, py = int(round(float(x) * scale)), int(round(float(y) * scale))
        elif coordinate_space == "normalized_target":
            if not (0.0 <= float(x) <= 1.0 and 0.0 <= float(y) <= 1.0):
                raise ValueError(f"normalized_target coordinates must be in [0.0, 1.0], got ({x}, {y})")
            ref = cbox if (use_client_area and cbox["width"] > 0 and cbox["height"] > 0) else wbox
            px = int(round(ref["left"] + float(x) * max(1, ref["width"] - 1)))
            py = int(round(ref["top"] + float(y) * max(1, ref["height"] - 1)))
        else:
            raise ValueError(f"Unsupported coordinate_space: {coordinate_space}")
        transform = {"coordinate_space": coordinate_space, "requested": {"x": float(x), "y": float(y)}, "resolved_physical": {"x": px, "y": py}, "window_rect": wbox, "client_rect": cbox, "dpi": geom["dpi"], "display_scale": scale, "dpi_awareness_state": get_dpi_awareness_status()["status"], "virtual_screen": geom["virtual_screen"], "partially_offscreen": geom["partially_offscreen"]}
        return px, py, transform

    def verify_target_and_point(self, *, hwnd: int, authorized_pids: Set[int], px: int, py: int, require_foreground: bool = True, require_within_target: bool = True, check_occlusion: bool = True, expected_window_rect: Optional[Dict[str, int]] = None, binding_check: Optional[Callable[[], Optional[str]]] = None) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        u = self._require_win32()
        details: Dict[str, Any] = {"hwnd": int(hwnd), "point": {"x": int(px), "y": int(py)}, "authorized_pids": sorted(int(p) for p in authorized_pids)}
        if binding_check is not None:
            berr = binding_check()
            if berr:
                return False, f"Target process binding invalid: {berr}", details
        h = wintypes.HWND(int(hwnd))
        if not hwnd or not u.IsWindow(h):
            return False, f"Target window HWND {hwnd} disappeared or is invalid", details
        if not u.IsWindowVisible(h):
            return False, f"Target window HWND {hwnd} is not visible", details
        win_pid = self.get_window_pid(hwnd)
        details["window_pid"] = win_pid
        if not authorized_pids:
            return False, "No authorized target PIDs provided", details
        if win_pid not in authorized_pids:
            return False, f"Target window HWND {hwnd} belongs to unauthorized pid={win_pid}", details
        geom = self.get_window_geometry(hwnd)
        wbox, vs = geom["window_rect"], geom["virtual_screen"]
        details["window_rect"], details["dpi"], details["display_scale"] = wbox, geom["dpi"], geom["display_scale"]
        if expected_window_rect is not None:
            for k in ("left", "top", "width", "height"):
                if k in expected_window_rect and int(expected_window_rect[k]) != int(wbox[k]):
                    return False, f"Stale target geometry: expected {k}={expected_window_rect[k]}, actual {wbox[k]}", details
        if require_foreground:
            fg = int(u.GetForegroundWindow() or 0)
            fg_pid = self.get_window_pid(fg) if fg else 0
            fg_title = self.get_window_title(fg) if fg else ""
            details.update({"foreground_hwnd": fg, "foreground_pid": fg_pid, "foreground_title": fg_title})
            if authorized_pids and fg_pid not in authorized_pids:
                return False, f"Foreground ownership check failed: foreground hwnd={fg} pid={fg_pid} title={fg_title!r}", details
        if not (vs["left"] <= px < vs["left"] + vs["width"] and vs["top"] <= py < vs["top"] + vs["height"]):
            return False, f"Resolved point ({px}, {py}) falls outside virtual screen bounds {vs}", details
        if require_within_target and not (wbox["left"] <= px < wbox["right"] and wbox["top"] <= py < wbox["bottom"]):
            return False, f"Resolved point ({px}, {py}) falls outside authorized target window bounds {wbox}", details
        if check_occlusion:
            pt_hwnd = int(u.WindowFromPoint(wintypes.POINT(int(px), int(py))) or 0)
            root_hwnd = int(u.GetAncestor(wintypes.HWND(pt_hwnd), GA_ROOT) or pt_hwnd) if pt_hwnd else 0
            pt_pid = self.get_window_pid(root_hwnd) if root_hwnd else 0
            pt_title = self.get_window_title(root_hwnd) if root_hwnd else ""
            details.update({"point_window_hwnd": root_hwnd, "point_window_pid": pt_pid, "point_window_title": pt_title})
            if authorized_pids and pt_pid not in authorized_pids:
                return False, f"Unrelated window covers target point ({px}, {py}): hwnd={root_hwnd} pid={pt_pid} title={pt_title!r}", details
        return True, None, details

    def _make_mouse_input(self, flags: int, dx: int = 0, dy: int = 0, data: int = 0) -> Any:
        inp = INPUT()
        inp.type = INPUT_MOUSE
        inp.mi = MOUSEINPUT(int(dx), int(dy), int(data) & 0xFFFFFFFF, int(flags), 0, self.tag)
        return inp

    def _send_inputs(self, inputs: List[Any]) -> None:
        if not inputs:
            return
        u = self._require_win32()
        arr = (INPUT * len(inputs))(*inputs)
        sent = int(u.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)))
        if sent != len(inputs):
            raise OSError(ctypes.get_last_error() or 1, f"SendInput dispatched {sent}/{len(inputs)} events (possible UIPI or secure desktop block)")

    def _move_physical(self, px: int, py: int) -> None:
        vs = self.get_virtual_screen()
        nx, ny = normalize_virtual_screen_absolute(px, py, vs["left"], vs["top"], vs["width"], vs["height"])
        self._send_inputs([self._make_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, nx, ny)])

    def release_all(self) -> Dict[str, Any]:
        released_buttons, errors = [], []
        for btn in list(self.held.buttons):
            try:
                if sys.platform == "win32" and btn in BUTTON_UP:
                    self._send_inputs([self._make_mouse_input(BUTTON_UP[btn])])
                self.held.mark_button_up(btn)
                released_buttons.append(btn)
            except Exception as exc:
                errors.append(f"Failed releasing mouse button {btn}: {exc}")
        return {"released_buttons": released_buttons, "errors": errors, "held_state_after": self.held.snapshot()}

    def observe_pointer(self, *, hwnd: int = 0, authorized_pids: Optional[Set[int]] = None) -> Dict[str, Any]:
        u = self._require_win32()
        pos, vs = self.get_cursor_pos(), self.get_virtual_screen()
        pt_hwnd = int(u.WindowFromPoint(wintypes.POINT(pos["x"], pos["y"])) or 0)
        root_hwnd = int(u.GetAncestor(wintypes.HWND(pt_hwnd), GA_ROOT) or pt_hwnd) if pt_hwnd else 0
        pt_pid = self.get_window_pid(root_hwnd) if root_hwnd else 0
        fg = int(u.GetForegroundWindow() or 0)
        fg_pid = self.get_window_pid(fg) if fg else 0
        auth = authorized_pids or set()
        target_geom = None
        if hwnd and u.IsWindow(wintypes.HWND(int(hwnd))):
            try:
                target_geom = self.get_window_geometry(hwnd)
            except Exception:
                target_geom = None
        return {
            "pointer_pos": pos,
            "virtual_screen": vs,
            "window_under_pointer": {"hwnd": root_hwnd, "pid": pt_pid, "title": self.get_window_title(root_hwnd) if root_hwnd else "", "belongs_to_target": (pt_pid in auth) if auth else None},
            "foreground_window": {"hwnd": fg, "pid": fg_pid, "title": self.get_window_title(fg) if fg else "", "belongs_to_target": (fg_pid in auth) if auth else None},
            "target_geometry": target_geom,
            "held_state": self.held.snapshot(),
            "input_origin": INPUT_ORIGIN_UNKNOWN,
            "observed_at_utc": _utc_now(),
        }

    def execute_pointer_operation(
        self,
        *,
        operation: str,
        hwnd: int,
        authorized_pids: Set[int],
        x: Optional[float] = None,
        y: Optional[float] = None,
        end_x: Optional[float] = None,
        end_y: Optional[float] = None,
        coordinate_space: str = "client_relative",
        button: str = "left",
        dx: int = 0,
        dy: int = 0,
        smooth: bool = False,
        steps: int = 8,
        step_delay_ms: int = 10,
        dwell_ms: int = 150,
        click_delay_ms: int = 40,
        require_foreground: bool = True,
        check_occlusion: bool = True,
        expected_window_rect: Optional[Dict[str, int]] = None,
        binding_check: Optional[Callable[[], Optional[str]]] = None,
        is_cancelled: Optional[Callable[[], bool]] = None,
        operator_monitor: Optional[OperatorInterruptMonitor] = None,
    ) -> Dict[str, Any]:
        dispatch_ts = _utc_now()
        t0 = time.perf_counter()
        before_pos = self.get_cursor_pos()
        trajectory: List[Dict[str, Any]] = []
        dispatched_events: List[str] = []
        cancellation_state = "NONE"
        interruption_reason: Optional[str] = None
        input_origin = INPUT_ORIGIN_UTAVO

        def _check_abort() -> Optional[str]:
            nonlocal cancellation_state, interruption_reason, input_origin
            if is_cancelled is not None and is_cancelled():
                cancellation_state = "CANCELLED"
                interruption_reason = "Run cancellation requested"
                return interruption_reason
            if operator_monitor is not None and operator_monitor.interrupted:
                cancellation_state = "OPERATOR_INTERRUPTED"
                interruption_reason = operator_monitor.interrupt_reason or "Operator input detected"
                input_origin = INPUT_ORIGIN_OPERATOR
                return interruption_reason
            if require_foreground and os.name == "nt" and self._user32 is not None:
                u = self._user32
                if not u.IsWindow(wintypes.HWND(hwnd)) or not u.IsWindowVisible(wintypes.HWND(hwnd)):
                    cancellation_state = "FOCUS_LOST"
                    interruption_reason = f"Target window hwnd={hwnd} closed or became invisible during pointer operation"
                    return interruption_reason
                fg = int(u.GetForegroundWindow() or 0)
                fg_pid = self.get_window_pid(fg) if fg else 0
                if authorized_pids and fg_pid not in authorized_pids:
                    cancellation_state = "FOCUS_LOST"
                    interruption_reason = f"Foreground ownership / focus lost during pointer operation: foreground hwnd={fg} belongs to unauthorized pid={fg_pid}"
                    return interruption_reason
            if binding_check is not None:
                berr = binding_check()
                if berr:
                    cancellation_state = "TARGET_IDENTITY_DRIFT"
                    interruption_reason = berr
                    return interruption_reason
            return None

        try:
            btn = str(button).lower()
            if btn not in BUTTON_DOWN:
                raise ValueError(f"Unsupported mouse button {button!r}; expected one of {sorted(BUTTON_DOWN)}")
            if int(steps) < 1 or int(steps) > 200:
                raise ValueError(f"Invalid movement steps={steps!r}; must be between 1 and 200")
            if float(step_delay_ms) < 0 or float(step_delay_ms) > 5000:
                raise ValueError(f"Invalid step_delay_ms={step_delay_ms!r}; must be between 0 and 5000")
            if float(dwell_ms) < 0 or float(dwell_ms) > 30000:
                raise ValueError(f"Invalid dwell_ms={dwell_ms!r}; must be between 0 and 30000")
            if float(click_delay_ms) < 0 or float(click_delay_ms) > 5000:
                raise ValueError(f"Invalid click_delay_ms={click_delay_ms!r}; must be between 0 and 5000")
            if operation == "scroll":
                if not math.isfinite(float(dx)) or not math.isfinite(float(dy)):
                    raise ValueError(f"Non-finite scroll amount dx={dx!r}, dy={dy!r}")
                if int(dx) == 0 and int(dy) == 0:
                    raise ValueError("scroll requires non-zero dx or dy")
                if abs(int(dx)) > 1000 or abs(int(dy)) > 1000:
                    raise ValueError(f"Excessive scroll amount dx={dx!r}, dy={dy!r}")
            if x is not None and not math.isfinite(float(x)):
                raise ValueError(f"Invalid non-finite coordinate x={x!r}")
            if y is not None and not math.isfinite(float(y)):
                raise ValueError(f"Invalid non-finite coordinate y={y!r}")
            if x is None or y is None:
                geom0 = self.get_window_geometry(hwnd)
                cbox = geom0["client_rect"]
                rx, ry = max(1, cbox["width"] // 2), max(1, cbox["height"] // 2)
                px, py, transform = self.resolve_coordinates(hwnd=hwnd, x=float(rx), y=float(ry), coordinate_space="client_relative")
            else:
                px, py, transform = self.resolve_coordinates(hwnd=hwnd, x=float(x), y=float(y), coordinate_space=coordinate_space)

            end_px, end_py, end_transform = None, None, None
            if operation == "drag":
                if end_x is None or end_y is None:
                    raise ValueError("drag requires end_x and end_y")
                if not math.isfinite(float(end_x)) or not math.isfinite(float(end_y)):
                    raise ValueError(f"Invalid non-finite drag end coordinate end_x={end_x!r}, end_y={end_y!r}")
                end_px, end_py, end_transform = self.resolve_coordinates(hwnd=hwnd, x=float(end_x), y=float(end_y), coordinate_space=coordinate_space)
        except (ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc), "requested_operation": operation, "dispatch_result": "REJECTED_PRE_DISPATCH", "input_origin": INPUT_ORIGIN_UTAVO, "coordinate_transform": None, "end_coordinate_transform": None, "before_pointer_pos": before_pos, "after_pointer_pos": self.get_cursor_pos(), "dispatched_events": dispatched_events, "trajectory": trajectory, "dispatch_timestamp_utc": dispatch_ts, "completion_timestamp_utc": _utc_now(), "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2), "cancellation_state": "REJECTED_PRE_DISPATCH", "interruption_reason": str(exc), "held_state_after": self.held.snapshot()}

        abort_err = _check_abort()
        if abort_err:
            cleanup = self.release_all()
            return {"ok": False, "error": abort_err, "requested_operation": operation, "input_origin": input_origin, "coordinate_transform": transform, "end_coordinate_transform": end_transform, "before_pointer_pos": before_pos, "after_pointer_pos": self.get_cursor_pos(), "dispatched_events": dispatched_events, "trajectory": trajectory, "dispatch_timestamp_utc": dispatch_ts, "completion_timestamp_utc": _utc_now(), "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2), "cancellation_state": cancellation_state, "interruption_reason": interruption_reason, "cleanup_release": cleanup, "held_state_after": self.held.snapshot()}

        ok, verr, vdetails = self.verify_target_and_point(hwnd=hwnd, authorized_pids=authorized_pids, px=px, py=py, require_foreground=require_foreground, require_within_target=True, check_occlusion=check_occlusion, expected_window_rect=expected_window_rect, binding_check=binding_check)
        if not ok:
            return {"ok": False, "error": verr, "requested_operation": operation, "input_origin": INPUT_ORIGIN_UTAVO, "coordinate_transform": transform, "end_coordinate_transform": end_transform, "verification": vdetails, "before_pointer_pos": before_pos, "after_pointer_pos": self.get_cursor_pos(), "dispatched_events": dispatched_events, "trajectory": trajectory, "dispatch_timestamp_utc": dispatch_ts, "completion_timestamp_utc": _utc_now(), "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2), "cancellation_state": "REJECTED_PRE_DISPATCH", "interruption_reason": verr, "held_state_after": self.held.snapshot()}

        if operation == "drag" and end_px is not None and end_py is not None:
            ok2, verr2, vdetails2 = self.verify_target_and_point(hwnd=hwnd, authorized_pids=authorized_pids, px=end_px, py=end_py, require_foreground=require_foreground, require_within_target=True, check_occlusion=check_occlusion, expected_window_rect=expected_window_rect, binding_check=binding_check)
            if not ok2:
                return {"ok": False, "error": f"Drag end point rejected: {verr2}", "requested_operation": operation, "input_origin": INPUT_ORIGIN_UTAVO, "coordinate_transform": transform, "end_coordinate_transform": end_transform, "verification": vdetails2, "before_pointer_pos": before_pos, "after_pointer_pos": self.get_cursor_pos(), "dispatched_events": dispatched_events, "trajectory": trajectory, "dispatch_timestamp_utc": dispatch_ts, "completion_timestamp_utc": _utc_now(), "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2), "cancellation_state": "REJECTED_PRE_DISPATCH", "interruption_reason": verr2, "held_state_after": self.held.snapshot()}

        clamped_steps = max(2, min(30, int(steps)))
        clamped_delay_s = max(0.001, min(0.050, float(step_delay_ms) / 1000.0))
        btn = str(button).lower()

        def _record_traj(tx: int, ty: int, kind: str) -> None:
            if len(trajectory) < 32:
                trajectory.append({"x": int(tx), "y": int(ty), "kind": kind, "t_ms": round((time.perf_counter() - t0) * 1000.0, 2)})

        def _move_to(tx: int, ty: int, *, use_smooth: bool, kind: str = "move") -> Optional[str]:
            if not use_smooth:
                ab = _check_abort()
                if ab:
                    return ab
                self._move_physical(tx, ty)
                dispatched_events.append(f"{kind}({tx},{ty})")
                _record_traj(tx, ty, kind)
                return None
            cur = self.get_cursor_pos()
            sx, sy = cur["x"], cur["y"]
            for i in range(1, clamped_steps + 1):
                ab = _check_abort()
                if ab:
                    return ab
                ix = int(round(sx + (tx - sx) * (i / float(clamped_steps))))
                iy = int(round(sy + (ty - sy) * (i / float(clamped_steps))))
                self._move_physical(ix, iy)
                _record_traj(ix, iy, kind)
                time.sleep(clamped_delay_s)
            dispatched_events.append(f"{kind}_smooth({sx},{sy}->{tx},{ty},steps={clamped_steps})")
            return None

        op_error: Optional[str] = None
        cleanup_info: Optional[Dict[str, Any]] = None
        try:
            if operation == "move_pointer":
                op_error = _move_to(px, py, use_smooth=smooth, kind="move")
            elif operation == "hover":
                op_error = _move_to(px, py, use_smooth=smooth, kind="hover_move")
                if not op_error:
                    rem = max(0.0, min(5.0, float(dwell_ms) / 1000.0))
                    end_t = time.perf_counter() + rem
                    while time.perf_counter() < end_t:
                        op_error = _check_abort()
                        if op_error:
                            break
                        time.sleep(min(0.02, max(0.0, end_t - time.perf_counter())))
                    if not op_error:
                        dispatched_events.append(f"hover_dwell({int(dwell_ms)}ms)")
            elif operation in ("click", "right_click", "double_click"):
                eff_btn = "right" if operation == "right_click" else btn
                clicks = 2 if operation == "double_click" else 1
                op_error = _move_to(px, py, use_smooth=smooth, kind="move")
                if not op_error:
                    time.sleep(0.015)
                    for cidx in range(clicks):
                        op_error = _check_abort()
                        if op_error:
                            break
                        self.held.mark_button_down(eff_btn)
                        self._send_inputs([self._make_mouse_input(BUTTON_DOWN[eff_btn])])
                        dispatched_events.append(f"mouse_down({eff_btn})")
                        time.sleep(0.012)
                        self._send_inputs([self._make_mouse_input(BUTTON_UP[eff_btn])])
                        self.held.mark_button_up(eff_btn)
                        dispatched_events.append(f"mouse_up({eff_btn})")
                        if clicks > 1 and cidx == 0:
                            time.sleep(max(0.015, min(0.25, float(click_delay_ms) / 1000.0)))
            elif operation == "mouse_down":
                op_error = _move_to(px, py, use_smooth=smooth, kind="move")
                if not op_error:
                    self.held.mark_button_down(btn)
                    self._send_inputs([self._make_mouse_input(BUTTON_DOWN[btn])])
                    dispatched_events.append(f"mouse_down({btn})")
            elif operation == "mouse_up":
                op_error = _move_to(px, py, use_smooth=smooth, kind="move")
                if not op_error:
                    self._send_inputs([self._make_mouse_input(BUTTON_UP[btn])])
                    self.held.mark_button_up(btn)
                    dispatched_events.append(f"mouse_up({btn})")
            elif operation == "drag":
                assert end_px is not None and end_py is not None
                op_error = _move_to(px, py, use_smooth=smooth, kind="drag_start_move")
                if not op_error:
                    time.sleep(0.015)
                    self.held.mark_button_down(btn)
                    self._send_inputs([self._make_mouse_input(BUTTON_DOWN[btn])])
                    dispatched_events.append(f"mouse_down({btn})")
                    time.sleep(0.025)
                    op_error = _move_to(end_px, end_py, use_smooth=True, kind="drag_step")
                    if not op_error:
                        time.sleep(0.020)
                        self._send_inputs([self._make_mouse_input(BUTTON_UP[btn])])
                        self.held.mark_button_up(btn)
                        dispatched_events.append(f"mouse_up({btn})")
            elif operation == "scroll":
                op_error = _move_to(px, py, use_smooth=smooth, kind="scroll_move")
                if not op_error:
                    time.sleep(0.015)
                    ev_list: List[Any] = []
                    if int(dy) != 0:
                        ev_list.append(self._make_mouse_input(MOUSEEVENTF_WHEEL, data=int(dy) * WHEEL_DELTA))
                        dispatched_events.append(f"wheel(dy={int(dy)})")
                    if int(dx) != 0:
                        ev_list.append(self._make_mouse_input(MOUSEEVENTF_HWHEEL, data=int(dx) * WHEEL_DELTA))
                        dispatched_events.append(f"hwheel(dx={int(dx)})")
                    if ev_list:
                        self._send_inputs(ev_list)
            else:
                raise ValueError(f"Unsupported pointer operation: {operation!r}")
        except Exception as exc:
            op_error = str(exc)
        finally:
            if op_error is not None and (self.held.buttons or self.held.keys):
                cleanup_info = self.release_all()

        after_pos = self.get_cursor_pos()
        return {
            "ok": op_error is None,
            "error": op_error,
            "requested_operation": operation,
            "button": ("right" if operation == "right_click" else btn) if operation in ("click", "right_click", "double_click", "mouse_down", "mouse_up", "drag") else None,
            "scroll_delta": {"dx": int(dx), "dy": int(dy)} if operation == "scroll" else None,
            "input_origin": input_origin,
            "dw_extra_info_tag": hex(self.tag),
            "coordinate_transform": transform,
            "end_coordinate_transform": end_transform,
            "verification": vdetails,
            "before_pointer_pos": before_pos,
            "after_pointer_pos": after_pos,
            "dispatched_events": dispatched_events,
            "trajectory": trajectory,
            "dispatch_timestamp_utc": dispatch_ts,
            "completion_timestamp_utc": _utc_now(),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "cancellation_state": cancellation_state,
            "interruption_reason": interruption_reason,
            "cleanup_release": cleanup_info,
            "held_state_after": self.held.snapshot(),
        }


# ---------------------------------------------------------------------------
# UTAVO v1.5.0 Phase 6 — Input attribution, independent Stop, no-focus contract
# ---------------------------------------------------------------------------
from enum import Enum as _Enum


class InputOrigin(str, _Enum):
    PHYSICAL = "physical"
    UTAVO = "utavo"
    TARGET = "target"
    UNKNOWN = "unknown"
    ASSISTIVE = "assistive"


def classify_input_origin(
    *,
    extra_info: int = 0,
    flags: int = 0,
    utavo_tag: int = UTAVO_INPUT_TAG,
    injected_flag_mask: int = 0x00000001,
    is_assistive: bool = False,
    source_pid: Optional[int] = None,
    target_pids: Optional[Set[int]] = None,
) -> InputOrigin:
    """Attribute an observed input event to physical, utavo, target, assistive, or unknown."""
    is_injected = bool(flags & injected_flag_mask)
    if not is_injected:
        return InputOrigin.PHYSICAL
    if extra_info == utavo_tag:
        return InputOrigin.UTAVO
    if is_assistive:
        return InputOrigin.ASSISTIVE
    if source_pid is not None and target_pids and source_pid in target_pids:
        return InputOrigin.TARGET
    return InputOrigin.UNKNOWN


class StopController:
    """Independent Stop-while-blocked latch that releases held inputs immediately on stop."""

    def __init__(self, *, on_stop: Optional[Callable[[], Any]] = None) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: Optional[str] = None
        self._on_stop = on_stop
        self._release_result: Any = None

    def trigger_stop(self, reason: str = "operator_stop") -> Dict[str, Any]:
        with self._lock:
            already = self._event.is_set()
            if not already:
                self._reason = reason
                self._event.set()
                if self._on_stop is not None:
                    try:
                        self._release_result = self._on_stop()
                    except Exception as exc:
                        self._release_result = {"error": str(exc)}
        return {"stopped": True, "already_stopped": already, "reason": self._reason, "release_result": self._release_result}

    @property
    def is_stopped(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> Optional[str]:
        return self._reason

    def wait_interruptible(self, timeout_seconds: float) -> bool:
        """Wait up to timeout_seconds; returns True immediately if stop was triggered."""
        return bool(self._event.wait(timeout=max(0.0, float(timeout_seconds))))


def verify_no_focus_theft(
    *,
    foreground_before_hwnd: Optional[int],
    foreground_after_hwnd: Optional[int],
    foreground_after_pid: Optional[int] = None,
    allowed_pids: Optional[Set[int]] = None,
) -> Dict[str, Any]:
    """Verify that a no-focus operation did not steal foreground focus."""
    if foreground_before_hwnd is None or foreground_after_hwnd is None:
        return {"focus_preserved": True, "violation": False, "reason": "foreground_hwnd_untracked"}
    if foreground_before_hwnd == foreground_after_hwnd:
        return {"focus_preserved": True, "violation": False, "reason": "foreground_hwnd_unchanged"}
    if allowed_pids is not None and foreground_after_pid is not None and foreground_after_pid in allowed_pids:
        return {"focus_preserved": True, "violation": False, "reason": "foreground_within_allowed_pids"}
    return {
        "focus_preserved": False,
        "violation": True,
        "reason": f"foreground_stolen: before_hwnd={foreground_before_hwnd}, after_hwnd={foreground_after_hwnd}, after_pid={foreground_after_pid}",
    }

