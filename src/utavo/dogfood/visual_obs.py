"""Target-scoped visual desktop observation: region cropping, visual diff, template matching, and Windows.Media.Ocr."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

try:
    from PIL import Image, ImageStat
except ImportError:
    Image = None  # type: ignore[assignment]
    ImageStat = None  # type: ignore[assignment]

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_screenshot_file(image_path: Path) -> Dict[str, Any]:
    """Unified screenshot validator shared by visual_obs, FlightRecorder, and EvidenceAuditor.

    Measures spatial variation *within* each individual color channel (never across RGB
    channels) so solid non-grayscale colors (e.g. solid red, green, blue, arbitrary RGB)
    and fully transparent images are consistently classified as blank while low-contrast
    meaningful images remain valid.
    """
    if not image_path.is_file():
        return {
            "status": "missing",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": "Screenshot file does not exist",
            "width": 0,
            "height": 0,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }
    size = image_path.stat().st_size
    if size < 32:
        return {
            "status": "invalid",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": f"Screenshot file too small ({size} bytes)",
            "width": 0,
            "height": 0,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }
    try:
        header = image_path.read_bytes()[:24]
    except Exception as exc:
        return {
            "status": "invalid",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": f"Failed to read screenshot header: {exc}",
            "width": 0,
            "height": 0,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }
    if not header.startswith(PNG_MAGIC):
        return {
            "status": "invalid",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": "File does not start with valid PNG signature",
            "width": 0,
            "height": 0,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }
    width = int.from_bytes(header[16:20], "big")
    height = int.from_bytes(header[20:24], "big")
    if width <= 0 or height <= 0:
        return {
            "status": "invalid",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": f"Invalid PNG dimensions {width}x{height}",
            "width": width,
            "height": height,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }

    if Image is None or ImageStat is None:
        return {
            "status": "decoder_unavailable",
            "valid": False,
            "file_exists": True,
            "header_valid": True,
            "pixel_decoded": False,
            "decoder_available": False,
            "reason_code": "VISUAL_DECODER_UNAVAILABLE",
            "is_blank_or_uniform": False,
            "error": "VISUAL_DECODER_UNAVAILABLE: Pillow pixel decoder is not installed; pixel content not verified",
            "width": width,
            "height": height,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
            "pillow_available": False,
        }

    try:
        with Image.open(image_path) as img:
            img.load()
            w, h = img.size
            if w <= 0 or h <= 0:
                return {
                    "status": "invalid",
                    "valid": False,
                    "is_blank_or_uniform": False,
                    "error": f"Invalid decoded image dimensions {w}x{h}",
                    "width": int(w),
                    "height": int(h),
                    "pixel_std": 0.0,
                    "max_channel_range": 0,
                    "channel_ranges": [],
                    "channel_stds": [],
                }
            bands = img.getbands()
            if "A" in bands:
                alpha_lo, alpha_hi = img.getchannel("A").getextrema()
                if alpha_hi == 0:
                    return {
                        "status": "blank",
                        "valid": False,
                        "is_blank_or_uniform": True,
                        "error": "Screenshot is completely transparent/blank",
                        "width": int(w),
                        "height": int(h),
                        "pixel_std": 0.0,
                        "max_channel_range": 0,
                        "channel_ranges": [0, 0, 0],
                        "channel_stds": [0.0, 0.0, 0.0],
                    }
            rgb = img.convert("RGB")
            extrema = rgb.getextrema()
            channel_ranges = [int(hi) - int(lo) for lo, hi in extrema]
            channel_stds = [float(s) for s in ImageStat.Stat(rgb).stddev]
    except Exception as exc:
        return {
            "status": "invalid",
            "valid": False,
            "is_blank_or_uniform": False,
            "error": f"Corrupt or unreadable PNG image: {exc}",
            "width": width,
            "height": height,
            "pixel_std": 0.0,
            "max_channel_range": 0,
            "channel_ranges": [],
            "channel_stds": [],
        }

    max_channel_range = max(channel_ranges) if channel_ranges else 0
    max_channel_std = max(channel_stds) if channel_stds else 0.0
    is_blank = (max_channel_range <= 2) or (max_channel_std < 0.25)
    return {
        "status": "blank" if is_blank else "valid",
        "valid": not is_blank,
        "file_exists": True,
        "header_valid": True,
        "pixel_decoded": True,
        "decoder_available": True,
        "reason_code": "VISUAL_EVIDENCE_NOT_VERIFIED" if is_blank else None,
        "is_blank_or_uniform": bool(is_blank),
        "error": "Screenshot is blank or uniform solid color" if is_blank else None,
        "width": int(w),
        "height": int(h),
        "pixel_std": round(max_channel_std, 4),
        "max_channel_range": int(max_channel_range),
        "channel_ranges": channel_ranges,
        "channel_stds": [round(s, 4) for s in channel_stds],
        "pillow_available": True,
    }


def analyze_screenshot(
    image_path: Path,
    prev_image_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate screenshot readability, spatial per-channel non-blank variance, dimensions, and optional diff vs previous."""
    if Image is None or np is None:
        return {"ok": False, "valid": False, "error": "Pillow and numpy are required for visual observation"}
    if not image_path.is_file():
        return {"ok": False, "valid": False, "error": f"Screenshot not found: {image_path}"}

    val = validate_screenshot_file(image_path)
    if val["status"] in {"missing", "invalid"}:
        return {
            "ok": False,
            "valid": False,
            "status": val["status"],
            "is_blank_or_uniform": False,
            "error": val["error"] or "Unreadable screenshot",
        }

    raw_bytes = image_path.read_bytes()
    digest = sha256_bytes(raw_bytes)
    img = Image.open(image_path).convert("RGB")
    arr = np.asarray(img, dtype=np.int16)
    is_blank = bool(val["is_blank_or_uniform"])

    out: Dict[str, Any] = {
        "ok": not is_blank,
        "valid": not is_blank,
        "status": val["status"],
        "path": str(image_path),
        "width": int(val["width"]),
        "height": int(val["height"]),
        "sha256": digest,
        "byte_size": len(raw_bytes),
        "pixel_std": val["pixel_std"],
        "max_channel_range": val["max_channel_range"],
        "channel_ranges": val["channel_ranges"],
        "channel_stds": val["channel_stds"],
        "is_blank_or_uniform": is_blank,
    }
    if is_blank:
        out["error"] = val["error"] or "Captured screenshot is blank or uniform solid color"

    if prev_image_path is not None and prev_image_path.is_file():
        try:
            prev_img = Image.open(prev_image_path).convert("RGB")
            if prev_img.size != img.size:
                prev_img = prev_img.resize(img.size, Image.Resampling.BILINEAR)
            prev_arr = np.asarray(prev_img, dtype=np.int16)
            diff = np.abs(arr - prev_arr)
            # A pixel is changed if max channel delta > 8
            changed_mask = np.max(diff, axis=2) > 8
            changed_fraction = float(np.mean(changed_mask))
            mean_abs_diff = float(np.mean(diff))
            out["diff"] = {
                "prev_path": str(prev_image_path),
                "changed_fraction": round(changed_fraction, 6),
                "mean_abs_diff": round(mean_abs_diff, 4),
                "visual_changed": bool(changed_fraction > 0.0005),
            }
        except Exception as exc:
            out["diff_error"] = str(exc)
    return out


def crop_target_region(
    image_path: Path,
    region: Dict[str, Any],
    output_path: Path,
) -> Dict[str, Any]:
    """Crop a target-relative region {x, y, width, height} (pixels or normalized 0..1) from a target screenshot."""
    if not image_path.is_file():
        return {"ok": False, "error": f"Source screenshot not found: {image_path}"}
    try:
        img = Image.open(image_path).convert("RGB")
    except Exception as exc:
        return {"ok": False, "error": f"Failed to open image: {exc}"}

    w, h = img.size
    normalized = bool(region.get("normalized", False))
    rx = float(region.get("x", region.get("left", 0)))
    ry = float(region.get("y", region.get("top", 0)))
    rw = float(region.get("width", region.get("w", w)))
    rh = float(region.get("height", region.get("h", h)))

    if normalized:
        x0 = int(round(rx * w))
        y0 = int(round(ry * h))
        cw = int(round(rw * w))
        ch = int(round(rh * h))
    else:
        x0 = int(round(rx))
        y0 = int(round(ry))
        cw = int(round(rw))
        ch = int(round(rh))

    if cw <= 0 or ch <= 0:
        return {"ok": False, "error": f"Invalid crop dimensions {cw}x{ch}"}
    x0 = max(0, min(x0, w - 1))
    y0 = max(0, min(y0, h - 1))
    x1 = max(x0 + 1, min(x0 + cw, w))
    y1 = max(y0 + 1, min(y0 + ch, h))

    cropped = img.crop((x0, y0, x1, y1))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    cropped.save(output_path, format="PNG")
    info = analyze_screenshot(output_path)
    info["region_pixels"] = {"x": x0, "y": y0, "width": x1 - x0, "height": y1 - y0}
    info["source_dimensions"] = {"width": w, "height": h}
    return info


def match_template(
    image_path: Path,
    template_path: Path,
    threshold: float = 0.85,
) -> Dict[str, Any]:
    """Pure-NumPy normalized cross-correlation template matching (bounded search)."""
    if not image_path.is_file() or not template_path.is_file():
        return {"ok": False, "matched": False, "error": "Image or template file missing"}
    try:
        img = np.asarray(Image.open(image_path).convert("L"), dtype=np.float32)
        tpl = np.asarray(Image.open(template_path).convert("L"), dtype=np.float32)
    except Exception as exc:
        return {"ok": False, "matched": False, "error": f"Failed to load images: {exc}"}

    ih, iw = img.shape
    th, tw = tpl.shape
    if th > ih or tw > iw or th < 2 or tw < 2:
        return {"ok": False, "matched": False, "error": f"Template ({tw}x{th}) incompatible with image ({iw}x{ih})"}

    # Downsample by 2x when large for fast deterministic coarse scan, then refine
    scale = 2 if (iw > 700 or ih > 500) and (tw >= 16 and th >= 16) else 1
    s_img = img[::scale, ::scale] if scale > 1 else img
    s_tpl = tpl[::scale, ::scale] if scale > 1 else tpl
    sh, sw = s_img.shape
    sth, stw = s_tpl.shape

    tpl_zero = s_tpl - np.mean(s_tpl)
    tpl_norm = float(np.sqrt(np.sum(tpl_zero * tpl_zero)))
    if tpl_norm < 1e-5:
        return {"ok": False, "matched": False, "error": "Template has zero variance"}

    # Vectorized sliding window via stride_tricks
    from numpy.lib.stride_tricks import sliding_window_view
    windows = sliding_window_view(s_img, (sth, stw))
    w_mean = np.mean(windows, axis=(2, 3), keepdims=True)
    w_zero = windows - w_mean
    num = np.sum(w_zero * tpl_zero, axis=(2, 3))
    den = np.sqrt(np.sum(w_zero * w_zero, axis=(2, 3))) * tpl_norm
    ncc = np.zeros_like(num, dtype=np.float32)
    np.divide(num, den, out=ncc, where=den > 1e-5)
    best_idx = np.unravel_index(int(np.argmax(ncc)), ncc.shape)
    best_score = float(ncc[best_idx])
    best_y, best_x = int(best_idx[0] * scale), int(best_idx[1] * scale)

    return {
        "ok": True,
        "matched": bool(best_score >= threshold),
        "score": round(best_score, 4),
        "threshold": float(threshold),
        "best_location": {"x": best_x, "y": best_y, "width": int(tw), "height": int(th)},
    }


def ocr_image(
    image_path: Path,
    language: str = "en-US",
    upscale: float = 2.0,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Observe visible text from a PNG using Windows built-in Windows.Media.Ocr (observation-only, not ground truth)."""
    t0 = time.monotonic()
    if os.name != "nt":
        return {"ok": False, "engine": "windows_media_ocr", "observation_only": True, "error": "Windows.Media.Ocr requires Windows"}
    if not image_path.is_file():
        return {"ok": False, "engine": "windows_media_ocr", "observation_only": True, "error": f"Image not found: {image_path}"}

    tmp_ocr_path: Optional[Path] = None
    try:
        img = Image.open(image_path).convert("RGB")
        orig_w, orig_h = img.size
        used_scale = 1.0
        target_path = image_path
        if upscale > 1.0 and orig_w * upscale <= 4096 and orig_h * upscale <= 4096:
            new_w = int(round(orig_w * upscale))
            new_h = int(round(orig_h * upscale))
            up_img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)
            fd, tmp_name = tempfile.mkstemp(prefix="utavo_ocr_", suffix=".png")
            os.close(fd)
            tmp_ocr_path = Path(tmp_name)
            up_img.save(tmp_ocr_path, format="PNG")
            target_path = tmp_ocr_path
            used_scale = float(upscale)

        payload = {"image_path": str(target_path), "language": language}
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        ps = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime] | Out-Null
[Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType=WindowsRuntime] | Out-Null
[Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime] | Out-Null

$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

$req = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("__PAYLOAD__")) | ConvertFrom-Json
$lang = [Windows.Globalization.Language]::new([string]$req.language)
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
if ($null -eq $engine) {
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
}
if ($null -eq $engine) {
    @{ ok = $false; error = "Windows.Media.Ocr engine unavailable for language $($req.language)" } | ConvertTo-Json -Compress
    exit 0
}
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync([string]$req.image_path)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bmp = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$res = Await ($engine.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
$stream.Dispose()

$lines = @()
foreach ($ln in $res.Lines) {
    $words = @()
    foreach ($w in $ln.Words) {
        $r = $w.BoundingRect
        $words += @{ text = [string]$w.Text; x = [double]$r.X; y = [double]$r.Y; width = [double]$r.Width; height = [double]$r.Height }
    }
    $lines += @{ text = [string]$ln.Text; words = $words }
}
$jsonStr = @{
    ok = $true
    language = [string]$engine.RecognizerLanguage.LanguageTag
    observed_text = [string]$res.Text
    lines = $lines
} | ConvertTo-Json -Depth 6 -Compress
"B64:" + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($jsonStr))
""".replace("__PAYLOAD__", encoded)

        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
        raw = r.stdout.strip()
        if not raw:
            return {
                "ok": False,
                "engine": "windows_media_ocr",
                "observation_only": True,
                "error": r.stderr.strip() or f"OCR helper exited {r.returncode}",
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        last_line = raw.splitlines()[-1].strip()
        if last_line.startswith("B64:"):
            data = json.loads(base64.b64decode(last_line[4:]).decode("utf-8"))
        else:
            data = json.loads(last_line)
        if not data.get("ok"):
            return {
                "ok": False,
                "engine": "windows_media_ocr",
                "observation_only": True,
                "error": data.get("error", "OCR failed"),
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        lines = data.get("lines") or []
        if used_scale != 1.0:
            for ln in lines:
                for w in ln.get("words") or []:
                    w["x"] = round(float(w.get("x", 0)) / used_scale, 2)
                    w["y"] = round(float(w.get("y", 0)) / used_scale, 2)
                    w["width"] = round(float(w.get("width", 0)) / used_scale, 2)
                    w["height"] = round(float(w.get("height", 0)) / used_scale, 2)
        word_count = sum(len(ln.get("words") or []) for ln in lines)
        observed_text = "\n".join(str(ln.get("text", "")) for ln in lines) if lines else str(data.get("observed_text") or "")
        return {
            "ok": True,
            "engine": "windows_media_ocr",
            "observation_only": True,
            "language": data.get("language", language),
            "observed_text": observed_text,
            "lines": lines,
            "line_count": len(lines),
            "word_count": word_count,
            "source_image": str(image_path),
            "source_dimensions": {"width": orig_w, "height": orig_h},
            "scale_factor": used_scale,
            "confidence_available": False,
            "limitations": [
                "Windows.Media.Ocr does not emit per-word confidence scores.",
                "OCR is an observation mechanism only and may misread punctuation or dense monospace glyphs; combine with independent state/file/process assertions.",
            ],
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "engine": "windows_media_ocr", "observation_only": True, "error": f"OCR timed out after {timeout}s"}
    except Exception as exc:
        return {"ok": False, "engine": "windows_media_ocr", "observation_only": True, "error": str(exc)}
    finally:
        if tmp_ocr_path is not None and tmp_ocr_path.exists():
            try:
                tmp_ocr_path.unlink()
            except OSError:
                pass
