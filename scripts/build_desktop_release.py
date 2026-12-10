"""Reproducible UTAVO Qualification Workbench production desktop build & packaging verifier."""
from __future__ import annotations
import hashlib, os, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "apps" / "utavo-desktop"
TAURI_DIR = APP_DIR / "src-tauri"
EXE = TAURI_DIR / "target" / "release" / "utavo-desktop.exe"
WV2 = TAURI_DIR / "target" / "release" / "WebView2Loader.dll"

def main() -> int:
    r_npm = subprocess.run(["npm.cmd" if os.name == "nt" else "npm", "run", "build"], cwd=str(APP_DIR))
    if r_npm.returncode != 0:
        return r_npm.returncode
    assert (APP_DIR / "dist" / "index.html").is_file(), "Frontend dist/index.html missing after npm run build"

    r_cargo = subprocess.run(["cargo", "build", "--release", "--features", "custom-protocol"], cwd=str(TAURI_DIR))
    if r_cargo.returncode != 0:
        return r_cargo.returncode

    assert EXE.is_file(), f"Missing {EXE}"
    assert WV2.is_file(), f"Missing {WV2} alongside {EXE}"
    data = EXE.read_bytes()
    assert b"index.html" in data, "Embedded frontendDist marker missing from release binary"
    print(f"OK: {EXE.name} ({EXE.stat().st_size} B, sha256={hashlib.sha256(data).hexdigest()}) + {WV2.name}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
