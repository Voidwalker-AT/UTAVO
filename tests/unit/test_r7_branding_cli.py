"""UTAVO v1.5.0 Round 7 ? Adaptive 5-Tier CLI Branding & Canonical Icon Asset Tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from utavo import __version__
from utavo.cli.branding import (
    UTAVO_ICON_MATRIX_16X16,
    VALID_TIERS,
    detect_terminal_tier,
    render_icon_lines,
    render_logo_banner,
)
from utavo.cli.main import app


runner = CliRunner()


def test_branding_zero_pillow_numpy_dependency():
    import utavo.cli.branding as bmod
    src = Path(bmod.__file__).read_text(encoding="utf-8")
    assert "import PIL" not in src
    assert "from PIL" not in src
    assert "import numpy" not in src


@pytest.mark.parametrize("tier", VALID_TIERS)
def test_all_five_terminal_tiers_render_cleanly(tier: str):
    rendered, meta = render_logo_banner(requested_tier=tier, width=80)
    assert meta["tier"] == tier
    assert meta["version"] == __version__
    assert meta["layout"] == "side_by_side"
    assert "UTAVO" in rendered
    assert "Qualification Workbench" in rendered
    assert f"Version {__version__}" in rendered
    if tier in ("truecolor", "ansi256", "ansi16"):
        assert "\x1b[" in rendered
        assert meta["ansi_used"] is True
    else:
        assert "\x1b[" not in rendered
        assert meta["ansi_used"] is False
    if tier == "ascii":
        assert all(ord(c) < 128 for c in rendered)
        assert meta["ascii_only"] is True


def test_capability_detection_no_color_redirected_and_cp1252():
    # NO_COLOR disables ANSI even on TTY
    t_nc = detect_terminal_tier(env={"NO_COLOR": "1", "COLORTERM": "truecolor", "TERM": "xterm-256color"}, is_tty=True, encoding="utf-8")
    assert t_nc == "unicode_mono"

    # Redirected stdout without FORCE_COLOR disables ANSI
    t_pipe = detect_terminal_tier(env={"COLORTERM": "truecolor", "TERM": "xterm-256color"}, is_tty=False, encoding="utf-8")
    assert t_pipe == "unicode_mono"

    # CP1252 / ASCII encoding falls back cleanly to Tier 5 ASCII
    t_cp = detect_terminal_tier(env={"COLORTERM": "truecolor"}, is_tty=True, encoding="cp1252")
    assert t_cp == "ascii"

    # TrueColor TTY
    t_tc = detect_terminal_tier(env={"COLORTERM": "truecolor", "TERM": "xterm-256color"}, is_tty=True, encoding="utf-8")
    assert t_tc == "truecolor"

    # 256-color TTY
    t_256 = detect_terminal_tier(env={"TERM": "xterm-256color"}, is_tty=True, encoding="utf-8")
    assert t_256 == "ansi256"

    # 16-color TTY
    t_16 = detect_terminal_tier(env={"TERM": "xterm"}, is_tty=True, encoding="utf-8")
    assert t_16 == "ansi16"

    # Dumb terminal
    t_dumb = detect_terminal_tier(env={"TERM": "dumb"}, is_tty=True, encoding="utf-8")
    assert t_dumb == "ascii"


def test_narrow_width_layouts():
    _, m_narrow = render_logo_banner(requested_tier="ascii", width=20)
    assert m_narrow["layout"] == "compact_text_only"
    _, m_stack = render_logo_banner(requested_tier="ascii", width=36)
    assert m_stack["layout"] == "stacked"
    _, m_wide = render_logo_banner(requested_tier="ascii", width=80)
    assert m_wide["layout"] == "side_by_side"


def test_cli_logo_command_and_non_contamination(monkeypatch):
    monkeypatch.setenv("UTAVO_DISALLOW_DEFAULT_DB", "1")

    # --json emits clean parseable JSON with zero ANSI codes
    res_json = runner.invoke(app, ["logo", "--json"])
    assert res_json.exit_code == 0, res_json.output
    assert "\x1b[" not in res_json.output
    payload = json.loads(res_json.output)
    assert payload["product"] == "UTAVO"
    assert payload["version"] == __version__
    assert payload["tier"] in VALID_TIERS

    # --ascii produces pure 7-bit ASCII
    res_ascii = runner.invoke(app, ["logo", "--ascii"])
    assert res_ascii.exit_code == 0, res_ascii.output
    assert "\x1b[" not in res_ascii.output
    assert all(ord(c) < 128 for c in res_ascii.output)
    assert f"Version {__version__}" in res_ascii.output

    # --color never produces zero ANSI
    res_nc = runner.invoke(app, ["logo", "--color", "never"])
    assert res_nc.exit_code == 0, res_nc.output
    assert "\x1b[" not in res_nc.output

    # --version remains strictly uncontaminated
    res_ver = runner.invoke(app, ["--version"])
    assert res_ver.exit_code == 0
    assert res_ver.output.strip() == f"UTAVO version {__version__}"


def test_canonical_utavo_icon_assets_valid():
    repo_root = Path(__file__).resolve().parents[2]
    docs_brand = repo_root / "docs" / "branding"
    tauri_icons = repo_root / "apps" / "utavo-desktop" / "src-tauri" / "icons"

    assert (docs_brand / "utavo-icon.svg").is_file()
    assert (docs_brand / "utavo-icon-mono.svg").is_file()
    for sz in (16, 32, 48, 64, 128, 256, 512):
        data = (docs_brand / f"utavo-icon-{sz}.png").read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n"
    ico = (tauri_icons / "icon.ico").read_bytes()
    assert ico[:4] == b"\x00\x00\x01\x00"
    for name in ("icon.png", "32x32.png", "128x128.png", "128x128@2x.png", "StoreLogo.png"):
        assert (tauri_icons / name).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
