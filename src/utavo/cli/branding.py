"""Adaptive terminal branding and logo rendering for UTAVO CLI.

Zero runtime dependency on Pillow or NumPy. The 16x16 pixel matrix is
statically derived from the canonical UTAVO master vector/raster icon.

Supports 5 adaptive terminal rendering tiers:
  1. truecolor    - 24-bit RGB ANSI half-block rendering
  2. ansi256      - ANSI 256-color half-block rendering
  3. ansi16       - ANSI 16-color half-block rendering
  4. unicode_mono - Monochrome Unicode grayscale density (no ANSI escapes)
  5. ascii        - 7-bit ASCII grayscale density (no ANSI escapes)
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .. import __version__

VALID_TIERS = ("truecolor", "ansi256", "ansi16", "unicode_mono", "ascii")
VALID_COLOR_MODES = ("auto", "always", "never")

# Canonical 16x16 RGBA-thresholded RGB matrix (None = transparent)
UTAVO_ICON_MATRIX_16X16: List[List[Optional[Tuple[int, int, int]]]] = [[None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None], [None, None, None, None, None, None, None, (121, 58, 236), (121, 58, 236), None, None, None, None, None, None, None], [None, None, None, None, None, (118, 59, 235), (118, 59, 235), (73, 42, 153), (73, 42, 153), (118, 59, 235), (118, 59, 235), None, None, None, None, None], [None, None, None, (114, 60, 235), (115, 59, 235), (87, 49, 182), (37, 30, 89), (61, 54, 113), (61, 54, 113), (37, 30, 89), (87, 49, 182), (115, 59, 235), (114, 60, 235), None, None, None], [None, None, (111, 60, 234), (95, 53, 202), (47, 34, 108), (25, 25, 66), (25, 25, 66), (52, 46, 100), (52, 46, 100), (25, 25, 66), (25, 25, 66), (64, 48, 131), (95, 53, 202), (111, 60, 234), None, None], [None, None, (108, 61, 234), (24, 25, 63), (24, 25, 63), (24, 25, 63), (24, 25, 63), (24, 25, 63), (24, 25, 63), (24, 25, 63), (126, 123, 214), (155, 132, 237), (24, 25, 63), (108, 61, 234), None, None], [None, None, (105, 62, 233), (23, 25, 61), (23, 25, 61), (23, 25, 61), (23, 25, 61), (23, 25, 61), (23, 25, 61), (92, 105, 178), (148, 146, 249), (137, 118, 214), (23, 25, 61), (105, 62, 233), None, None], [None, None, (102, 63, 233), (22, 25, 59), (37, 96, 141), (50, 124, 177), (25, 34, 70), (22, 25, 59), (58, 75, 130), (132, 154, 249), (132, 131, 225), (31, 32, 70), (22, 25, 59), (102, 63, 233), None, None], [None, None, (99, 64, 232), (21, 24, 57), (45, 137, 188), (67, 183, 248), (70, 147, 212), (46, 68, 116), (116, 161, 248), (124, 146, 236), (44, 47, 92), (21, 24, 57), (21, 24, 57), (99, 64, 232), None, None], [None, None, (96, 64, 231), (20, 24, 54), (22, 34, 66), (59, 153, 211), (83, 176, 248), (99, 168, 248), (116, 161, 248), (53, 65, 115), (20, 24, 54), (20, 24, 54), (20, 24, 54), (96, 64, 231), None, None], [None, None, (93, 65, 231), (19, 24, 52), (19, 24, 52), (22, 33, 64), (71, 147, 211), (99, 168, 248), (60, 84, 137), (19, 24, 52), (19, 24, 52), (19, 24, 52), (19, 24, 52), (93, 65, 231), None, None], [None, None, (90, 66, 230), (76, 58, 196), (36, 34, 95), (18, 23, 50), (22, 32, 62), (57, 74, 124), (36, 38, 75), (18, 23, 50), (18, 23, 50), (36, 34, 95), (76, 58, 196), (90, 66, 230), None, None], [None, None, None, (87, 67, 230), (87, 67, 230), (65, 53, 173), (25, 28, 70), (54, 52, 98), (54, 52, 98), (25, 28, 70), (65, 53, 173), (87, 67, 230), (87, 67, 230), None, None, None], [None, None, None, None, None, (84, 68, 229), (83, 68, 229), (49, 45, 137), (49, 45, 137), (83, 68, 229), (84, 68, 229), None, None, None, None, None], [None, None, None, None, None, None, None, (80, 69, 229), (80, 69, 229), None, None, None, None, None, None, None], [None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None]]

_ANSI16_PALETTE: List[Tuple[int, int, int, int, int]] = [
    # (r, g, b, fg_code, bg_code)
    (0, 0, 0, 30, 40),
    (170, 0, 0, 31, 41),
    (0, 170, 0, 32, 42),
    (170, 85, 0, 33, 43),
    (0, 0, 170, 34, 44),
    (170, 0, 170, 35, 45),
    (0, 170, 170, 36, 46),
    (170, 170, 170, 37, 47),
    (85, 85, 85, 90, 100),
    (255, 85, 85, 91, 101),
    (85, 255, 85, 92, 102),
    (255, 255, 85, 93, 103),
    (85, 85, 255, 94, 104),
    (255, 85, 255, 95, 105),
    (85, 255, 255, 96, 106),
    (255, 255, 255, 97, 107),
]


def _rgb_to_luma(rgb: Tuple[int, int, int]) -> float:
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def _rgb_to_ansi256(rgb: Tuple[int, int, int]) -> int:
    r, g, b = rgb
    if abs(r - g) < 8 and abs(g - b) < 8:
        if r < 8:
            return 16
        if r > 248:
            return 231
        return int(round(((r - 8) / 247.0) * 24.0)) + 232
    ri = int(round(r / 255.0 * 5.0))
    gi = int(round(g / 255.0 * 5.0))
    bi = int(round(b / 255.0 * 5.0))
    return 16 + 36 * ri + 6 * gi + bi


def _rgb_to_ansi16(rgb: Tuple[int, int, int]) -> Tuple[int, int]:
    r, g, b = rgb
    best_fg, best_bg = 37, 47
    best_d = 10**9
    for pr, pg, pb, fg, bg in _ANSI16_PALETTE:
        d = (r - pr) ** 2 + (g - pg) ** 2 + (b - pb) ** 2
        if d < best_d:
            best_d = d
            best_fg, best_bg = fg, bg
    return best_fg, best_bg


def _supports_unicode(encoding: Optional[str]) -> bool:
    enc = (encoding or "").lower().replace("_", "-")
    if not enc:
        return True
    return "utf" in enc


def detect_terminal_tier(
    *,
    color_mode: str = "auto",
    force_ascii: bool = False,
    requested_tier: str = "auto",
    env: Optional[Mapping[str, str]] = None,
    is_tty: Optional[bool] = None,
    encoding: Optional[str] = None,
) -> str:
    """Select the safest supported terminal rendering tier."""
    if force_ascii:
        return "ascii"
    if requested_tier and requested_tier != "auto":
        if requested_tier not in VALID_TIERS:
            raise ValueError(f"Unsupported tier: {requested_tier}. Choose from {VALID_TIERS}")
        return requested_tier

    env_map = os.environ if env is None else env
    tty = sys.stdout.isatty() if is_tty is None else bool(is_tty)
    enc = getattr(sys.stdout, "encoding", "utf-8") if encoding is None else encoding
    uni = _supports_unicode(enc)

    if color_mode == "never":
        return "unicode_mono" if uni else "ascii"

    no_color = "NO_COLOR" in env_map and str(env_map.get("NO_COLOR", "")) != ""
    force_color = str(env_map.get("FORCE_COLOR", "")).strip().lower() not in {"", "0", "false"}
    term = str(env_map.get("TERM", "")).strip().lower()
    colorterm = str(env_map.get("COLORTERM", "")).strip().lower()
    wt_session = bool(env_map.get("WT_SESSION"))

    if no_color and color_mode != "always":
        return "unicode_mono" if uni else "ascii"

    if color_mode == "auto":
        if not tty and not force_color:
            return "unicode_mono" if uni else "ascii"
        if term == "dumb":
            return "ascii"

    if not uni:
        return "ascii"

    if "truecolor" in colorterm or "24bit" in colorterm or wt_session:
        return "truecolor"
    if "256color" in term or color_mode == "always":
        return "ansi256" if "truecolor" not in colorterm else "truecolor"
    if term and term != "dumb":
        return "ansi16"
    return "ansi16" if (tty or force_color or color_mode == "always") else "unicode_mono"


def render_icon_lines(
    matrix: Sequence[Sequence[Optional[Tuple[int, int, int]]]] = UTAVO_ICON_MATRIX_16X16,
    *,
    tier: str = "truecolor",
) -> List[str]:
    """Render a 16x16 RGB/None matrix into 8 terminal lines for the given tier."""
    if tier not in VALID_TIERS:
        raise ValueError(f"Unsupported tier: {tier}")
    height = len(matrix)
    width = len(matrix[0]) if height else 0
    lines: List[str] = []

    if tier in ("truecolor", "ansi256", "ansi16"):
        for y in range(0, height, 2):
            row_top = matrix[y]
            row_bot = matrix[y + 1] if y + 1 < height else [None] * width
            buf: List[str] = []
            for x in range(width):
                top = row_top[x]
                bot = row_bot[x]
                if top is None and bot is None:
                    buf.append(" ")
                elif top is not None and bot is None:
                    if tier == "truecolor":
                        buf.append(f"\x1b[38;2;{top[0]};{top[1]};{top[2]}m\u2580\x1b[0m")
                    elif tier == "ansi256":
                        buf.append(f"\x1b[38;5;{_rgb_to_ansi256(top)}m\u2580\x1b[0m")
                    else:
                        fg, _ = _rgb_to_ansi16(top)
                        buf.append(f"\x1b[{fg}m\u2580\x1b[0m")
                elif top is None and bot is not None:
                    if tier == "truecolor":
                        buf.append(f"\x1b[38;2;{bot[0]};{bot[1]};{bot[2]}m\u2584\x1b[0m")
                    elif tier == "ansi256":
                        buf.append(f"\x1b[38;5;{_rgb_to_ansi256(bot)}m\u2584\x1b[0m")
                    else:
                        fg, _ = _rgb_to_ansi16(bot)
                        buf.append(f"\x1b[{fg}m\u2584\x1b[0m")
                else:
                    assert top is not None and bot is not None
                    if tier == "truecolor":
                        buf.append(
                            f"\x1b[38;2;{top[0]};{top[1]};{top[2]}m"
                            f"\x1b[48;2;{bot[0]};{bot[1]};{bot[2]}m\u2580\x1b[0m"
                        )
                    elif tier == "ansi256":
                        buf.append(
                            f"\x1b[38;5;{_rgb_to_ansi256(top)}m"
                            f"\x1b[48;5;{_rgb_to_ansi256(bot)}m\u2580\x1b[0m"
                        )
                    else:
                        fg, _ = _rgb_to_ansi16(top)
                        _, bg = _rgb_to_ansi16(bot)
                        buf.append(f"\x1b[{fg};{bg}m\u2580\x1b[0m")
            lines.append("".join(buf))
        return lines

    # Monochrome Unicode (Tier 4) / ASCII (Tier 5) with high-contrast checkmark separation:
    # Distinct cyan/white checkmark pixels stand out sharply against the darker shield body.
    def _is_checkmark(px: Optional[Tuple[int, int, int]]) -> bool:
        if px is None:
            return False
        r, g, b = px
        return (g >= 170 and b >= 180) or (r >= 210 and g >= 210 and b >= 210)

    def _is_border(px: Optional[Tuple[int, int, int]]) -> bool:
        if px is None:
            return False
        r, g, b = px
        return not _is_checkmark(px) and (b >= 110 or g >= 95)

    for y in range(0, height, 2):
        row_top = matrix[y]
        row_bot = matrix[y + 1] if y + 1 < height else [None] * width
        buf = []
        for x in range(width):
            top = row_top[x]
            bot = row_bot[x]
            if top is None and bot is None:
                buf.append(" ")
            elif _is_checkmark(top) or _is_checkmark(bot):
                if tier == "unicode_mono":
                    if _is_checkmark(top) and _is_checkmark(bot):
                        buf.append("\u2588")
                    elif _is_checkmark(top):
                        buf.append("\u2580")
                    else:
                        buf.append("\u2584")
                else:
                    buf.append("#" if (_is_checkmark(top) and _is_checkmark(bot)) else "@")
            elif _is_border(top) or _is_border(bot):
                buf.append("\u2592" if tier == "unicode_mono" else "+")
            else:
                buf.append("\u2591" if tier == "unicode_mono" else ".")
        lines.append("".join(buf))
    return lines


def render_logo_banner(
    *,
    product_name: str = "UTAVO",
    subtitle: str = "Qualification Workbench",
    version: Optional[str] = None,
    matrix: Sequence[Sequence[Optional[Tuple[int, int, int]]]] = UTAVO_ICON_MATRIX_16X16,
    color_mode: str = "auto",
    force_ascii: bool = False,
    requested_tier: str = "auto",
    width: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
    is_tty: Optional[bool] = None,
    encoding: Optional[str] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Render a compact developer-tool banner with icon and dynamic version metadata."""
    ver = __version__ if version is None else version
    tier = detect_terminal_tier(
        color_mode=color_mode,
        force_ascii=force_ascii,
        requested_tier=requested_tier,
        env=env,
        is_tty=is_tty,
        encoding=encoding,
    )
    term_width = shutil.get_terminal_size(fallback=(80, 24)).columns if width is None else int(width)
    icon_lines = render_icon_lines(matrix, tier=tier)
    use_ansi = tier in ("truecolor", "ansi256", "ansi16")

    if use_ansi:
        title_line = f"\x1b[1;38;2;167;139;250m{product_name}\x1b[0m" if tier == "truecolor" else f"\x1b[1;35m{product_name}\x1b[0m"
        sub_line = f"\x1b[38;2;148;163;184m{subtitle}\x1b[0m" if tier == "truecolor" else f"\x1b[37m{subtitle}\x1b[0m"
        ver_line = f"\x1b[38;2;56;189;248mVersion {ver}\x1b[0m" if tier == "truecolor" else f"\x1b[36mVersion {ver}\x1b[0m"
    else:
        title_line = product_name
        sub_line = subtitle
        ver_line = f"Version {ver}"

    if term_width < 24:
        rendered = "\n".join([title_line, sub_line, ver_line])
        layout = "compact_text_only"
    elif term_width < 44:
        rendered = "\n".join(icon_lines + ["", title_line, sub_line, ver_line])
        layout = "stacked"
    else:
        meta_rows = {2: title_line, 3: sub_line, 4: ver_line}
        out_lines = []
        for idx, ic in enumerate(icon_lines):
            suffix = f"   {meta_rows[idx]}" if idx in meta_rows else ""
            out_lines.append(f"{ic}{suffix}")
        rendered = "\n".join(out_lines)
        layout = "side_by_side"

    meta = {
        "product": product_name,
        "subtitle": subtitle,
        "version": ver,
        "tier": tier,
        "layout": layout,
        "width": term_width,
        "ansi_used": use_ansi,
        "ascii_only": tier == "ascii",
    }
    return rendered, meta
