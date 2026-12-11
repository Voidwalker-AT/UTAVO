"""Phase 1 regression tests: Windows CP1252 / non-UTF-8 subprocess Unicode safety for CLI & MCP."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _cp1252_env(db_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["UTAVO_DB_PATH"] = str(db_path)
    env["PYTHONIOENCODING"] = "cp1252"
    env["PYTHONUTF8"] = "0"
    return env


def test_cli_unicode_paths_and_json_under_cp1252_subprocess(tmp_path: Path) -> None:
    """Verify python -m utavo, python -m utavo.cli.main, and utavo.exe survive CP1252 redirected stdio."""
    unicode_dir = tmp_path / "proj_café_日本語_→"
    unicode_dir.mkdir()
    (unicode_dir / "app.py").write_text(
        "import argparse\np = argparse.ArgumentParser(description='Unicode ✓ → λ')\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "unicode_cp1252.db"
    env = _cp1252_env(db_path)

    # 1. python -m utavo inspect --json on Unicode path
    r1 = subprocess.run(
        [sys.executable, "-m", "utavo", "inspect", str(unicode_dir), "--json"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert r1.returncode == 0, r1.stderr
    d1 = json.loads(r1.stdout)
    assert "proj_café_日本語_→" in d1["project_root"]

    # 2. python -m utavo.cli.main project add --json with Unicode name and path
    r2 = subprocess.run(
        [sys.executable, "-m", "utavo.cli.main", "project", "add", str(unicode_dir), "--name", "Café → ✓", "--json"],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert r2.returncode == 0, r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["name"] == "Café → ✓"

    # 3. utavo.exe console script if present next to sys.executable
    utavo_exe = Path(sys.executable).parent / ("utavo.exe" if os.name == "nt" else "utavo")
    if utavo_exe.is_file():
        r3 = subprocess.run(
            [str(utavo_exe), "inspect", str(unicode_dir), "--json"],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(tmp_path),
        )
        assert r3.returncode == 0, r3.stderr
        d3 = json.loads(r3.stdout)
        assert "proj_café_日本語_→" in d3["project_root"]


def test_mcp_stdio_unicode_integrity_under_cp1252(tmp_path: Path) -> None:
    """Verify MCP stdio server handles Unicode paths and emits valid JSON-RPC under CP1252."""
    unicode_dir = tmp_path / "mcp_café_→"
    unicode_dir.mkdir()
    (unicode_dir / "cli.py").write_text("import argparse\nargparse.ArgumentParser()\n", encoding="utf-8")
    db_path = tmp_path / "mcp_cp1252.db"
    env = _cp1252_env(db_path)

    req_init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    req_call = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "suggest_product_onboarding", "arguments": {"project_path": str(unicode_dir)}},
        },
        ensure_ascii=False,
    )
    payload = (req_init + "\n" + req_call + "\n").encode("utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "utavo", "mcp", "serve"],
        input=payload,
        capture_output=True,
        env=env,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    lines = [ln for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    resp2 = json.loads(lines[1])
    assert resp2["result"]["isError"] is False
    assert "mcp_café_→" in resp2["result"]["structuredContent"]["result"]["project_root"]
