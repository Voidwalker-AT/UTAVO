"""Regression tests for Phase 0 defects: detection accuracy, boundaries, and legacy DB preservation."""

import hashlib
import sqlite3
import subprocess
import sys
import warnings
from pathlib import Path
from uuid import uuid4

import pytest

from utavo.discovery.engine import DiscoveryEngine
from utavo.models.discovery import ScannerConfig, WarningCode
from utavo.persistence.database import Database, get_db_path_from_env, get_default_db_path
from utavo.persistence.repositories.discovery_repository import DiscoveryRepository
from utavo.persistence.repositories.project_repository import ProjectRepository


class TestFalseDetectionRepairs:
    """Verify generic folders, manifests, and filenames do not cause false positives."""

    def test_generic_tests_dir_and_plain_pyproject_trigger_no_runners_or_frameworks(
        self, tmp_path: Path
    ) -> None:
        proj = tmp_path / "generic_py"
        (proj / "tests").mkdir(parents=True)
        (proj / "main.py").write_text("print('plain script')\n", encoding="utf-8")
        (proj / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
        (proj / "tests" / "test_basic.py").write_text("def helper(): return 1\n", encoding="utf-8")
        (proj / "pyproject.toml").write_text(
            '[project]\nname = "plain"\nversion = "0.1.0"\n'
            'description = "Mentions pytest and fastapi in description only"\n',
            encoding="utf-8",
        )

        snapshot = DiscoveryEngine().analyze(proj)

        assert snapshot.language_names == ["Python"]
        assert snapshot.framework_names == []
        assert snapshot.test_tool_names == []

    def test_generic_js_files_and_tests_dir_trigger_no_runners_or_frameworks(
        self, tmp_path: Path
    ) -> None:
        proj = tmp_path / "generic_js"
        (proj / "tests").mkdir(parents=True)
        (proj / "index.js").write_text("console.log('hi');\n", encoding="utf-8")
        (proj / "server.js").write_text("export const x = 1;\n", encoding="utf-8")
        (proj / "tests" / "sample.test.js").write_text("// no runner imported\n", encoding="utf-8")
        (proj / "package.json").write_text('{"name": "plain-js", "version": "1.0.0"}', encoding="utf-8")

        snapshot = DiscoveryEngine().analyze(proj)

        assert snapshot.language_names == ["JavaScript"]
        assert "TypeScript" not in snapshot.language_names
        assert snapshot.framework_names == []
        assert snapshot.test_tool_names == []

    def test_malformed_manifests_do_not_crash_or_hallucinate(self, tmp_path: Path) -> None:
        proj = tmp_path / "malformed"
        proj.mkdir()
        (proj / "package.json").write_text("{not valid json", encoding="utf-8")
        (proj / "pyproject.toml").write_text("[project\nbroken = ", encoding="utf-8")

        snapshot = DiscoveryEngine().analyze(proj)

        assert snapshot.language_names == []
        assert snapshot.framework_names == []
        assert snapshot.test_tool_names == []

    def test_explicit_evidence_triggers_accurate_detections(self, tmp_path: Path) -> None:
        proj = tmp_path / "real_py"
        (proj / "tests").mkdir(parents=True)
        (proj / "pyproject.toml").write_text(
            '[project]\nname = "real"\nversion = "0.1.0"\ndependencies = ["fastapi>=0.110"]\n'
            '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
            encoding="utf-8",
        )
        (proj / "tests" / "test_u.py").write_text(
            "import unittest\nclass T(unittest.TestCase): pass\n",
            encoding="utf-8",
        )

        snapshot = DiscoveryEngine().analyze(proj)

        assert snapshot.language_names == ["Python"]
        assert snapshot.framework_names == ["FastAPI"]
        assert sorted(snapshot.test_tool_names) == ["pytest", "unittest"]
        for finding in snapshot.findings:
            assert len(finding.evidence) >= 1


class TestReadOnlyAndBoundaryEnforcement:
    """Verify discovery never writes target files and enforces depth/file/byte/junction limits."""

    def test_discovery_is_strictly_read_only(self, tmp_path: Path) -> None:
        proj = tmp_path / "readonly_proj"
        proj.mkdir()
        target_file = proj / "mod.py"
        target_file.write_text("import pytest\n", encoding="utf-8")

        before_hash = hashlib.sha256(target_file.read_bytes()).hexdigest()
        before_entries = sorted(p.name for p in proj.iterdir())

        DiscoveryEngine().analyze(proj)

        after_hash = hashlib.sha256(target_file.read_bytes()).hexdigest()
        after_entries = sorted(p.name for p in proj.iterdir())
        assert before_hash == after_hash
        assert before_entries == after_entries

    def test_max_depth_marks_snapshot_incomplete(self, tmp_path: Path) -> None:
        proj = tmp_path / "deep"
        deep_dir = proj / "a" / "b" / "c"
        deep_dir.mkdir(parents=True)
        (deep_dir / "hidden.py").write_text("x = 1\n", encoding="utf-8")

        config = ScannerConfig(max_depth=1)
        snapshot = DiscoveryEngine(config).analyze(proj)

        assert snapshot.incomplete is True
        assert any(w.code == WarningCode.LIMIT_EXCEEDED for w in snapshot.warnings)
        assert snapshot.language_names == []

    def test_max_total_bytes_marks_snapshot_incomplete(self, tmp_path: Path) -> None:
        proj = tmp_path / "bytes_limit"
        proj.mkdir()
        (proj / "a.py").write_text("a" * 200, encoding="utf-8")
        (proj / "b.py").write_text("b" * 200, encoding="utf-8")

        config = ScannerConfig(max_total_bytes=250)
        snapshot = DiscoveryEngine(config).analyze(proj)

        assert snapshot.incomplete is True
        assert any(w.code == WarningCode.LIMIT_EXCEEDED for w in snapshot.warnings)

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junction boundary test")
    def test_windows_junction_outside_root_is_not_followed(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside_secret"
        outside.mkdir()
        (outside / "Cargo.toml").write_text('[package]\nname = "outside"\n', encoding="utf-8")
        (outside / "lib.rs").write_text("pub fn secret() {}\n", encoding="utf-8")

        proj = tmp_path / "authorized_root"
        proj.mkdir()
        (proj / "main.py").write_text("x = 1\n", encoding="utf-8")

        junction = proj / "linked_outside"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr

        snapshot = DiscoveryEngine().analyze(proj)

        assert snapshot.language_names == ["Python"]
        assert "Rust" not in snapshot.language_names
        assert any(w.code == WarningCode.JUNCTION_ENCOUNTERED for w in snapshot.warnings)


class TestLegacyPreservationAndCompat:
    """Verify legacy ProofStack DBs, env vars, and import shim keep working."""

    def test_legacy_proofstack_db_preserved_instead_of_creating_empty_utavo_db(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("UTAVO_DB_PATH", raising=False)
        monkeypatch.delenv("PROOFSTACK_DB_PATH", raising=False)
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

        legacy_dir = tmp_path / "ProofStack"
        legacy_dir.mkdir(parents=True)
        legacy_db_path = legacy_dir / "proofstack.db"

        # Seed a legacy ProofStack database with a project and snapshot
        legacy_proj_dir = tmp_path / "existing_proj"
        legacy_proj_dir.mkdir()
        pid = str(uuid4())
        sid = str(uuid4())
        conn = sqlite3.connect(str(legacy_db_path))
        conn.executescript(
            """
            CREATE TABLE projects (
                id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT,
                registered_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE discovery_snapshots (
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL, created_at TEXT NOT NULL,
                scanner_config TEXT NOT NULL, findings TEXT NOT NULL, warnings TEXT NOT NULL,
                stats TEXT NOT NULL, incomplete INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        conn.execute(
            "INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?)",
            (pid, str(legacy_proj_dir.resolve()), "LegacyProj", "2026-10-01T10:00:00", "2026-10-01T10:00:00", "{}"),
        )
        conn.execute(
            "INSERT INTO discovery_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, pid, "2026-10-01T10:05:00", "{}", "[]", "[]", "{}", 0),
        )
        conn.commit()
        conn.close()

        resolved = get_default_db_path()
        assert resolved == legacy_db_path

        db = Database()
        projects = ProjectRepository(db).list_all()
        assert len(projects) == 1
        assert str(projects[0].id) == pid
        assert projects[0].name == "LegacyProj"
        snapshots = DiscoveryRepository(db).get_by_project(projects[0].id)
        assert len(snapshots) == 1
        assert str(snapshots[0].id) == sid

    def test_env_var_fallback_to_proofstack_db_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        custom = tmp_path / "legacy_env.db"
        monkeypatch.delenv("UTAVO_DB_PATH", raising=False)
        monkeypatch.setenv("PROOFSTACK_DB_PATH", str(custom))
        assert get_db_path_from_env() == custom

    def test_proofstack_import_shim_resolves_to_utavo(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            import proofstack
            from proofstack.persistence.database import Database as LegacyDatabase

        assert LegacyDatabase is Database
        assert proofstack.__version__ == "0.1.0"
