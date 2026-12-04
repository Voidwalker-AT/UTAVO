"""Smoke and integration tests for UTAVO CLI and core functionality."""

import json
import subprocess
import sys
from pathlib import Path
from uuid import UUID

import pytest

from utavo.discovery.engine import DiscoveryEngine
from utavo.models.discovery import DiscoverySnapshot, ScannerConfig
from utavo.models.project import Project
from utavo.persistence.database import Database
from utavo.persistence.repositories.discovery_repository import DiscoveryRepository
from utavo.persistence.repositories.project_repository import ProjectRepository
from utavo.services.project_service import ProjectAlreadyExistsError, ProjectService


class TestProjectRegistration:
    """Test project registration functionality."""

    @pytest.fixture
    def temp_db(self, tmp_path: Path) -> Database:
        return Database(tmp_path / "test.db")

    def test_register_project(self, temp_db: Database, tmp_path: Path) -> None:
        project_service = ProjectService(temp_db)
        test_dir = tmp_path / "test_project"
        test_dir.mkdir()

        project = project_service.register(test_dir, "Test Project")

        assert project.id is not None
        assert project.path == test_dir.resolve()
        assert project.name == "Test Project"
        assert project.display_name == "Test Project"

    def test_list_projects_empty(self, temp_db: Database) -> None:
        project_service = ProjectService(temp_db)
        assert project_service.list_all() == []

    def test_list_projects(self, temp_db: Database, tmp_path: Path) -> None:
        project_service = ProjectService(temp_db)
        test_dir1 = tmp_path / "test_project1"
        test_dir1.mkdir()
        test_dir2 = tmp_path / "test_project2"
        test_dir2.mkdir()

        project_service.register(test_dir1, "Project 1")
        project_service.register(test_dir2, "Project 2")

        assert len(project_service.list_all()) == 2

    def test_duplicate_project(self, temp_db: Database, tmp_path: Path) -> None:
        project_service = ProjectService(temp_db)
        test_dir = tmp_path / "test_project"
        test_dir.mkdir()

        project_service.register(test_dir, "Project 1")
        with pytest.raises(ProjectAlreadyExistsError):
            project_service.register(test_dir, "Project 2")


class TestDiscoveryEngine:
    """Test discovery engine functionality."""

    def test_discover_python_project(self, tmp_path: Path) -> None:
        engine = DiscoveryEngine()
        project_dir = tmp_path / "python_project"
        project_dir.mkdir()
        (project_dir / "main.py").write_text("print('hello')", encoding="utf-8")
        (project_dir / "requirements.txt").write_text("fastapi\npytest\n", encoding="utf-8")

        snapshot = engine.analyze(project_dir)

        assert snapshot.project_id == UUID(int=0)
        assert snapshot.stats.files_scanned == 2
        assert "Python" in snapshot.language_names
        assert "FastAPI" in snapshot.framework_names
        assert "pytest" in snapshot.test_tool_names

    def test_discover_empty_project(self, tmp_path: Path) -> None:
        engine = DiscoveryEngine()
        project_dir = tmp_path / "empty_project"
        project_dir.mkdir()

        snapshot = engine.analyze(project_dir)

        assert snapshot.stats.files_scanned == 0
        assert snapshot.languages == []
        assert snapshot.frameworks == []
        assert snapshot.test_tools == []

    def test_discover_javascript_project(self, tmp_path: Path) -> None:
        engine = DiscoveryEngine()
        project_dir = tmp_path / "js_project"
        project_dir.mkdir()
        (project_dir / "app.js").write_text("console.log('hello')", encoding="utf-8")
        (project_dir / "package.json").write_text(
            '{"name":"test","dependencies":{"express":"^4.0.0"}}',
            encoding="utf-8",
        )

        snapshot = engine.analyze(project_dir)

        assert "JavaScript" in snapshot.language_names
        assert "TypeScript" not in snapshot.language_names
        assert "Express" in snapshot.framework_names


class TestPersistence:
    """Test persistence layer."""

    @pytest.fixture
    def temp_db(self, tmp_path: Path) -> Database:
        return Database(tmp_path / "test.db")

    def test_project_persistence(self, temp_db: Database, tmp_path: Path) -> None:
        repo = ProjectRepository(temp_db)
        test_dir = tmp_path / "test_project"
        test_dir.mkdir()

        project = Project(path=test_dir, name="Test")
        repo.create(project)

        retrieved = repo.get_by_id(project.id)
        assert retrieved is not None
        assert retrieved.name == "Test"
        assert retrieved.path == test_dir.resolve()

    def test_snapshot_persistence(self, temp_db: Database, tmp_path: Path) -> None:
        project_repo = ProjectRepository(temp_db)
        snapshot_repo = DiscoveryRepository(temp_db)

        test_dir = tmp_path / "test_project"
        test_dir.mkdir()
        project = Project(path=test_dir, name="Test")
        project_repo.create(project)

        snapshot = DiscoverySnapshot(
            project_id=project.id,
            scanner_config=ScannerConfig(),
        )
        snapshot_repo.create(snapshot)

        retrieved = snapshot_repo.get_by_id(snapshot.id)
        assert retrieved is not None
        assert retrieved.project_id == snapshot.project_id


class TestCLI:
    """Test installed CLI functionality without PYTHONPATH hacks."""

    def test_cli_help_and_version(self, tmp_path: Path) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "utavo", "--help"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert result.returncode == 0
        assert "UTAVO" in result.stdout

    def test_cli_project_end_to_end_distinct_processes(self, tmp_path: Path) -> None:
        db_file = tmp_path / "cli_e2e.db"
        sample_proj = tmp_path / "sample_proj"
        sample_proj.mkdir()
        (sample_proj / "app.py").write_text("x = 1\n", encoding="utf-8")

        add_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "utavo",
                "--db-path",
                str(db_file),
                "project",
                "add",
                str(sample_proj),
                "--name",
                "Sample",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert add_res.returncode == 0, add_res.stderr
        added = json.loads(add_res.stdout)
        project_id = added["id"]

        list_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "utavo",
                "--db-path",
                str(db_file),
                "project",
                "list",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert list_res.returncode == 0, list_res.stderr
        listed = json.loads(list_res.stdout)
        assert len(listed) == 1
        assert listed[0]["id"] == project_id

        analyze_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "utavo",
                "--db-path",
                str(db_file),
                "project",
                "analyze",
                project_id,
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert analyze_res.returncode == 0, analyze_res.stderr
        analyzed = json.loads(analyze_res.stdout)
        assert analyzed["languages"] == ["Python"]
        assert analyzed["frameworks"] == []
        assert analyzed["test_tools"] == []

        show_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "utavo",
                "--db-path",
                str(db_file),
                "project",
                "show",
                project_id,
                "--snapshots",
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert show_res.returncode == 0, show_res.stderr
        shown = json.loads(show_res.stdout)
        assert shown["id"] == project_id
        assert len(shown["snapshots"]) == 1
