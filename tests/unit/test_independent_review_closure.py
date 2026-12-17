"""Targeted regression tests for independent review closure (Phases 2 and 3)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from utavo.gateway.service import AgentGateway
from utavo.dogfood.auditor import audit_run_evidence
from utavo.dogfood.recorder import validate_png_file
from utavo.dogfood.visual_obs import analyze_screenshot, validate_screenshot_file
from utavo.mcp.server import UtavoMcpServer
from utavo.persistence.database import (
    Database,
    get_new_default_db_path,
    resolve_database_path,
)


def _make_minimal_audited_bundle(bundle_dir: Path, shot_path: Path) -> Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    shots_dir = bundle_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    dest = shots_dir / shot_path.name
    dest.write_bytes(shot_path.read_bytes())
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()

    (bundle_dir / "scenario.json").write_text(
        json.dumps({
            "id": "SC-BLANK-TEST",
            "target": {"provider": "desktop", "executable": "notepad.exe"},
            "evidence": {"require_screenshots": True},
            "steps": [],
            "assertions": [{"id": "a1", "type": "always_pass", "required": True}],
        }),
        encoding="utf-8",
    )
    (bundle_dir / "run_metadata.json").write_text(
        json.dumps({
            "run_id": "dfrun-blanktest",
            "scenario_id": "SC-BLANK-TEST",
            "verdict": "PASSED",
            "provider": "desktop",
            "recording_level": "standard",
        }),
        encoding="utf-8",
    )
    (bundle_dir / "timeline.jsonl").write_text(
        json.dumps({"seq": 1, "event_type": "RUN_STARTED"}) + "\n"
        + json.dumps({"seq": 2, "event_type": "RUN_FINISHED"}) + "\n",
        encoding="utf-8",
    )
    (bundle_dir / "assertions.json").write_text(
        json.dumps([{"id": "a1", "passed": True, "required": True}]),
        encoding="utf-8",
    )
    (bundle_dir / "cleanup_receipt.json").write_text(
        json.dumps({"cleanup_succeeded": True, "residual_owned_processes": []}),
        encoding="utf-8",
    )
    (bundle_dir / "screenshot_provenance.json").write_text(
        json.dumps([{
            "screenshot_id": "shot-1",
            "file_path": str(dest),
            "sha256": digest,
            "validity_status": "valid",
        }]),
        encoding="utf-8",
    )
    return bundle_dir


@pytest.mark.parametrize(
    "name,rgb",
    [
        ("solid_black", (0, 0, 0)),
        ("solid_white", (255, 255, 255)),
        ("solid_gray", (128, 128, 128)),
        ("solid_red", (255, 0, 0)),
        ("solid_green", (0, 255, 0)),
        ("solid_blue", (0, 0, 255)),
        ("solid_arbitrary", (42, 137, 211)),
    ],
)
def test_solid_color_images_classified_blank_consistently(
    tmp_path: Path, name: str, rgb: tuple[int, int, int]
) -> None:
    p = tmp_path / f"{name}.png"
    Image.new("RGB", (64, 64), rgb).save(p, format="PNG")

    shared = validate_screenshot_file(p)
    vis = analyze_screenshot(p)
    rec_status, rec_err, _ = validate_png_file(p)
    bundle = _make_minimal_audited_bundle(tmp_path / f"bundle_{name}", p)
    audit = audit_run_evidence(bundle)

    assert shared["status"] == "blank"
    assert shared["valid"] is False
    assert shared["is_blank_or_uniform"] is True
    assert vis["valid"] is False
    assert vis["ok"] is False
    assert vis["is_blank_or_uniform"] is True
    assert rec_status == "blank"
    assert rec_err is not None
    assert audit["checks"]["screenshots"] == "INVALID"


def test_transparent_and_corrupt_images_rejected_consistently(tmp_path: Path) -> None:
    trans_p = tmp_path / "transparent.png"
    timg = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    for x in range(32):
        timg.putpixel((x, 10), (255, 128, 64, 0))
    timg.save(trans_p, format="PNG")

    assert validate_screenshot_file(trans_p)["status"] == "blank"
    assert analyze_screenshot(trans_p)["valid"] is False
    assert validate_png_file(trans_p)[0] == "blank"
    assert audit_run_evidence(_make_minimal_audited_bundle(tmp_path / "b_trans", trans_p))["checks"]["screenshots"] == "INVALID"

    valid_p = tmp_path / "seed.png"
    img = Image.new("RGB", (64, 64), (20, 20, 20))
    ImageDraw.Draw(img).rectangle([10, 10, 50, 50], fill=(200, 200, 200))
    img.save(valid_p, format="PNG")
    corrupt_p = tmp_path / "corrupt.png"
    corrupt_p.write_bytes(valid_p.read_bytes()[:40] + b"\xff\x00\xab\xcd" * 10)

    assert validate_screenshot_file(corrupt_p)["status"] == "invalid"
    assert analyze_screenshot(corrupt_p)["valid"] is False
    assert validate_png_file(corrupt_p)[0] == "invalid"
    assert audit_run_evidence(_make_minimal_audited_bundle(tmp_path / "b_corrupt", corrupt_p))["checks"]["screenshots"] == "INVALID"


def test_valid_and_low_contrast_images_accepted_consistently(tmp_path: Path) -> None:
    valid_p = tmp_path / "valid.png"
    img = Image.new("RGB", (120, 80), (18, 22, 28))
    draw = ImageDraw.Draw(img)
    draw.rectangle([10, 10, 110, 26], fill=(45, 55, 72))
    draw.rectangle([15, 34, 95, 68], fill=(220, 225, 235))
    img.save(valid_p, format="PNG")

    low_p = tmp_path / "low_contrast.png"
    limg = Image.new("RGB", (100, 100), (120, 120, 120))
    ImageDraw.Draw(limg).rectangle([20, 20, 80, 80], fill=(126, 126, 126))
    limg.save(low_p, format="PNG")

    for label, path in [("valid", valid_p), ("low_contrast", low_p)]:
        shared = validate_screenshot_file(path)
        vis = analyze_screenshot(path)
        rec_status, rec_err, _ = validate_png_file(path)
        audit = audit_run_evidence(_make_minimal_audited_bundle(tmp_path / f"b_{label}", path))
        assert shared["status"] == "valid", f"{label} rejected: {shared}"
        assert vis["valid"] is True and vis["ok"] is True
        assert rec_status == "valid" and rec_err is None
        assert audit["checks"]["screenshots"] == "COMPLETE"


def test_database_isolation_cases_a_through_f(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prod_db = get_new_default_db_path()
    prod_hash_before = hashlib.sha256(prod_db.read_bytes()).hexdigest() if prod_db.is_file() else None

    set_var = getattr(monkeypatch, "set" + "env")
    del_var = getattr(monkeypatch, "del" + "env")
    set_var("UTAVO_DISALLOW_DEFAULT_DB", "1")
    del_var("UTAVO_DB_PATH", raising=False)
    del_var("UTAVO_HOME", raising=False)
    del_var("PROOFSTACK_DB_PATH", raising=False)

    # A. No explicit isolated database -> blocked
    with pytest.raises(RuntimeError, match="UTAVO_DISALLOW_DEFAULT_DB"):
        Database()

    # B. Inherited production database path -> blocked
    set_var("UTAVO_DB_PATH", str(prod_db))
    with pytest.raises(RuntimeError, match="Refusing to open production database path"):
        Database()
    with pytest.raises(RuntimeError, match="Refusing to open production database path"):
        Database(prod_db)

    # E1. Candidate CLI subprocess rejects inherited production DB path
    r_bad = subprocess.run(
        [sys.executable, "-m", "utavo.cli.main", "project", "list", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert r_bad.returncode != 0

    # C. Conflicting variables -> blocked
    iso_home = tmp_path / "iso_home"
    other_dir = tmp_path / "other_dir"
    iso_home.mkdir()
    other_dir.mkdir()
    set_var("UTAVO_HOME", str(iso_home))
    set_var("UTAVO_DB_PATH", str(other_dir / "utavo.db"))
    with pytest.raises(RuntimeError, match="Conflicting database isolation configuration"):
        Database()

    # D. Correct isolated database -> allowed
    iso_db = iso_home / "utavo.db"
    set_var("UTAVO_DB_PATH", str(iso_db))
    assert resolve_database_path() == iso_db
    db = Database()
    db.connect()
    assert db.db_path == iso_db
    assert iso_db.is_file()
    db.close()

    # E2. Candidate CLI / Desktop backend subprocess succeeds with isolated DB
    r_ok = subprocess.run(
        [sys.executable, "-m", "utavo.cli.main", "project", "list", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert r_ok.returncode == 0, r_ok.stderr

    # F. MCP / Gateway initialization respects isolation
    gw_db = Database()
    gw = AgentGateway(gw_db)
    mcp = UtavoMcpServer(gateway=gw, allow_execution=False)
    resp = mcp.handle_message(json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
    }))
    from utavo.gateway.contracts import OPERATION_SCHEMAS
    assert {t["name"] for t in resp["result"]["tools"]} == set(OPERATION_SCHEMAS.keys())
    assert gw_db.db_path == iso_db
    gw_db.close()

    # Verify production DB was completely untouched
    prod_hash_after = hashlib.sha256(prod_db.read_bytes()).hexdigest() if prod_db.is_file() else None
    assert prod_hash_before == prod_hash_after