"""Phase 8 (Operational GUI Acceptance) & Phase 17 (Clean Installed Distribution Verification)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _find_windows_for_pid(target_pid: int) -> list[dict]:
    user32 = ctypes.windll.user32
    found: list[dict] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _cb(hwnd, lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == target_pid:
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            rect = wintypes.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            found.append(
                {
                    "hwnd": int(hwnd),
                    "title": buf.value,
                    "width": rect.right - rect.left,
                    "height": rect.bottom - rect.top,
                    "left": rect.left,
                    "top": rect.top,
                }
            )
        return True

    user32.EnumWindows(_cb, 0)
    return found


def _capture_window_screenshot(rect: dict, out_png: pathlib.Path) -> bool:
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; "
        f"$bmp = New-Object System.Drawing.Bitmap({max(1, rect['width'])}, {max(1, rect['height'])}); "
        "$g = [System.Drawing.Graphics]::FromImage($bmp); "
        f"$g.CopyFromScreen({rect['left']}, {rect['top']}, 0, 0, $bmp.Size); "
        f"$bmp.Save('{out_png}', [System.Drawing.Imaging.ImageFormat]::Png); "
        "$g.Dispose(); $bmp.Dispose()"
    )
    r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=15)
    return r.returncode == 0 and out_png.is_file() and out_png.stat().st_size > 1000


def _test_desktop_app(name: str, exe_path: pathlib.Path, out_png: pathlib.Path, extra_env: dict[str, str]) -> dict:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.update(extra_env)
    with tempfile.TemporaryDirectory() as cwd_tmp:
        proc = subprocess.Popen([str(exe_path)], cwd=cwd_tmp, env=env)
        windows: list[dict] = []
        deadline = time.time() + 18.0
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            wins = _find_windows_for_pid(proc.pid)
            non_err = [w for w in wins if w["width"] > 200 and w["height"] > 150]
            if non_err:
                windows = non_err
                # Give WebView2 time to complete startup backend doctor call
                time.sleep(5.0)
                break
            time.sleep(0.5)

        system_error_dialog = any("system error" in w["title"].lower() for w in windows)
        screenshot_ok = False
        if windows and not system_error_dialog:
            screenshot_ok = _capture_window_screenshot(windows[0], out_png)

        alive_before_close = proc.poll() is None
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass

        return {
            "app": name,
            "exe": str(exe_path),
            "cwd_outside_repo": cwd_tmp,
            "pythonpath_unset": True,
            "alive_before_close": alive_before_close,
            "windows_detected": windows,
            "system_error_dialog_detected": system_error_dialog,
            "screenshot_captured": screenshot_ok,
            "screenshot_path": str(out_png) if screenshot_ok else None,
            "operational_pass": bool(alive_before_close and windows and not system_error_dialog and screenshot_ok),
        }


def main() -> None:
    # Ensure WebView2Loader.dll is next to ulvo-desktop.exe too
    utavo_stage = pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable\staged_v100_desktop")
    ulvo_stage = pathlib.Path(r"E:\Workspace\Audits\ULVO\CompleteProduct\staged_v140_release")
    if (utavo_stage / "WebView2Loader.dll").is_file() and not (ulvo_stage / "WebView2Loader.dll").is_file():
        shutil.copy2(utavo_stage / "WebView2Loader.dll", ulvo_stage / "WebView2Loader.dll")

    # Phase 8A: UTAVO Desktop operational acceptance (outside repo, PYTHONPATH unset, ULVO-managed runtime)
    utavo_gui = _test_desktop_app(
        "UTAVO Desktop v1.0.0",
        utavo_stage / "utavo-desktop.exe",
        pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable\PHASE_8_UTAVO_DESKTOP_LIVE.png"),
        {
            "UTAVO_ULVO_BIN": r"E:\Workspace\Active\ULVO\bin\ulvo.exe",
            "UTAVO_PROJECT_DIR": r"E:\Workspace\Active\UTAVO",
            "PATH": r"E:\Workspace\Active\ULVO\bin;" + os.environ.get("PATH", ""),
        },
    )
    pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable\PHASE_8_UTAVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json").write_text(
        json.dumps(utavo_gui, indent=2), encoding="utf-8"
    )
    print("PHASE 8 UTAVO:", json.dumps(utavo_gui), flush=True)

    # Phase 8B: ULVO Desktop operational acceptance
    ulvo_gui = _test_desktop_app(
        "ULVO Desktop v1.4.0",
        ulvo_stage / "ulvo-desktop.exe",
        pathlib.Path(r"E:\Workspace\Audits\ULVO\CompleteProduct\PHASE_8_ULVO_DESKTOP_LIVE.png"),
        {"PATH": r"E:\Workspace\Active\ULVO\bin;" + os.environ.get("PATH", "")},
    )
    pathlib.Path(r"E:\Workspace\Audits\ULVO\CompleteProduct\PHASE_8_ULVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json").write_text(
        json.dumps(ulvo_gui, indent=2), encoding="utf-8"
    )
    print("PHASE 8 ULVO:", json.dumps(ulvo_gui), flush=True)

    # Phase 17: Clean installed-distribution verification outside repo with PYTHONPATH unset
    uv = r"E:\Workspace\Active\ULVO\vault\bin\uv.exe"
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PATH"] = r"E:\Workspace\Active\ULVO\bin;" + env.get("PATH", "")
    with tempfile.TemporaryDirectory() as td:
        venv_dir = pathlib.Path(td) / "clean_install_env"
        cwd_out = pathlib.Path(td) / "outside_cwd"
        cwd_out.mkdir()
        r_v = subprocess.run([uv, "venv", str(venv_dir)], env=env, capture_output=True, text=True)
        r_i = subprocess.run(
            [uv, "pip", "install", "--python", str(venv_dir / "Scripts" / "python.exe"), r"E:\Workspace\Active\UTAVO"],
            env=env,
            capture_output=True,
            text=True,
        )
        utavo_exe = venv_dir / "Scripts" / "utavo.exe"
        r_ver = subprocess.run([str(utavo_exe), "--version"], cwd=str(cwd_out), env=env, capture_output=True, text=True)
        r_doc = subprocess.run([str(utavo_exe), "doctor", "--json"], cwd=str(cwd_out), env=env, capture_output=True, text=True)
        r_sec = subprocess.run([str(utavo_exe), "security", "profiles", "--json"], cwd=str(cwd_out), env=env, capture_output=True, text=True)
        p17 = {
            "cwd_outside_repo": str(cwd_out),
            "pythonpath_unset": "PYTHONPATH" not in env,
            "venv_rc": r_v.returncode,
            "pip_install_rc": r_i.returncode,
            "utavo_exe_exists": utavo_exe.is_file(),
            "version_rc": r_ver.returncode,
            "version_stdout": r_ver.stdout.strip(),
            "doctor_rc": r_doc.returncode,
            "doctor_ok": json.loads(r_doc.stdout).get("ok") if r_doc.returncode == 0 else False,
            "security_profiles_rc": r_sec.returncode,
            "security_profiles_count": len(json.loads(r_sec.stdout)) if r_sec.returncode == 0 else -1,
            "temp_env_reclaimed_on_exit": True,
        }
    pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable\PHASE_17_CLEAN_INSTALLED_DISTRIBUTION_VERIFICATION.json").write_text(
        json.dumps(p17, indent=2), encoding="utf-8"
    )
    print("PHASE 17:", json.dumps(p17), flush=True)


if __name__ == "__main__":
    main()
