"""Unit tests for UTAVO Phase 1 centralized qualification catalog, resolver, verdicts, and additive DB."""

from pathlib import Path
from uuid import UUID, uuid4

import pytest

from utavo.catalog.loader import CatalogError, load_catalog_from_dicts, load_default_catalog
from utavo.catalog.resolver import resolve_qualification_plan
from utavo.execution.ulvo_cli_adapter import (
    aggregate_qualification_verdict,
    validate_arg_vector,
    validate_entrypoint,
)
from utavo.models.project import Project
from utavo.models.qualification import (
    ProductClassification,
    QualificationVerdict,
    RequirementLevel,
    RequirementResult,
    RequirementVerdict,
)
from utavo.persistence.database import Database
from utavo.persistence.repositories.project_repository import ProjectRepository
from utavo.persistence.repositories.qualification_repository import (
    ProductClassificationRepository,
)


def test_default_catalog_loads_with_provenance_and_cli_profile() -> None:
    cat = load_default_catalog()
    assert cat.version == "1.0.0"
    assert len(cat.content_hash) == 64
    prof = cat.get_profile("software.cli_application")
    assert prof.domain == "software"
    assert "cli.entrypoint_available" in prof.mandatory_requirement_ids
    assert "cli.machine_readable_output" in prof.capability_requirement_ids


def test_catalog_rejects_duplicate_ids_and_unknown_profile_refs() -> None:
    with pytest.raises(CatalogError, match="unknown requirement"):
        load_catalog_from_dicts(
            [
                {
                    "catalog_version": "1.0.0",
                    "requirements": [],
                    "profiles": [
                        {
                            "id": "bad.profile",
                            "domain": "software",
                            "category": "bad.profile",
                            "title": "Bad",
                            "description": "Bad",
                            "mandatory_requirement_ids": ["does.not.exist"],
                        }
                    ],
                }
            ]
        )

    dup_req = {
        "id": "r1",
        "level": "L0",
        "title": "R1",
        "description": "R1",
        "check_kind": "k",
        "acceptance_criteria": "a",
        "adapter_type": "ulvo_cli",
    }
    with pytest.raises(CatalogError, match="Duplicate requirement ID"):
        load_catalog_from_dicts([{"catalog_version": "1.0.0", "requirements": [dup_req, dup_req]}])


def test_deterministic_resolution_and_mandatory_enforcement_without_capabilities() -> None:
    cat = load_default_catalog()
    pid = uuid4()
    cls = ProductClassification(
        project_id=pid,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=[],
    )
    plan1 = resolve_qualification_plan(cat, cls)
    plan2 = resolve_qualification_plan(cat, cls)
    assert [r.requirement_id for r in plan1.applicable_requirements] == [
        r.requirement_id for r in plan2.applicable_requirements
    ]
    app_ids = [r.requirement_id for r in plan1.applicable_requirements]
    assert "universal.ulvo_runtime_resolvable" in app_ids
    assert "software.project_root_valid" in app_ids
    assert "cli.entrypoint_available" in app_ids
    assert "cli.benign_invocation_succeeds" in app_ids
    assert "cli.help_documented" in app_ids
    assert "cli.invalid_invocation_nonzero" in app_ids
    na_ids = [r.requirement_id for r in plan1.non_applicable_requirements]
    assert "cli.json_output_valid" in na_ids
    assert "cli.interactive_tty_protocol" in na_ids
    assert plan1.conflicts == []
    assert "cli.entrypoint_available" in plan1.deduplicated_requirement_ids


def test_unknown_profile_fails_clearly() -> None:
    cat = load_default_catalog()
    cls = ProductClassification(project_id=uuid4(), profile_ids=["does.not.exist"])
    with pytest.raises(CatalogError, match="Unknown qualification profile"):
        resolve_qualification_plan(cat, cls)


def test_conflict_surfacing_and_duplicate_mandatory_precedence() -> None:
    cat = load_catalog_from_dicts(
        [
            {
                "catalog_version": "1.0.0",
                "requirements": [
                    {
                        "id": "req.a",
                        "level": "L2",
                        "title": "A",
                        "description": "A",
                        "mandatory": False,
                        "domains": ["d"],
                        "categories": ["d.cat"],
                        "check_kind": "k",
                        "acceptance_criteria": "a",
                        "adapter_type": "ulvo_cli",
                        "conflicts_with": ["req.b"],
                    },
                    {
                        "id": "req.b",
                        "level": "L3",
                        "title": "B",
                        "description": "B",
                        "mandatory": True,
                        "domains": ["d"],
                        "categories": ["d.cat"],
                        "capabilities": ["cap.b"],
                        "check_kind": "k",
                        "acceptance_criteria": "b",
                        "adapter_type": "ulvo_cli",
                    },
                ],
                "profiles": [
                    {
                        "id": "d.cat",
                        "domain": "d",
                        "category": "d.cat",
                        "title": "Cat",
                        "description": "Cat",
                        "mandatory_requirement_ids": ["req.a"],
                        "capability_requirement_ids": {"cap.b": ["req.b"]},
                    }
                ],
            }
        ]
    )
    cls = ProductClassification(
        project_id=uuid4(),
        domains=["d"],
        categories=["d.cat"],
        capabilities=["cap.b"],
        profile_ids=["d.cat"],
    )
    plan = resolve_qualification_plan(cat, cls)
    req_a = next(r for r in plan.applicable_requirements if r.requirement_id == "req.a")
    assert req_a.mandatory is True
    assert "req.a" in plan.deduplicated_requirement_ids
    assert len(plan.conflicts) == 1
    assert "req.a" in plan.conflicts[0] and "req.b" in plan.conflicts[0]


def test_safe_entrypoint_and_arg_validation_rejects_shell_injection() -> None:
    assert validate_entrypoint("utavo") == (["utavo"], None)
    assert validate_entrypoint("python -m utavo") == (["python", "-m", "utavo"], None)
    assert validate_entrypoint("utavo; rm -rf /")[0] is None
    assert validate_entrypoint("../evil")[0] is None
    assert validate_arg_vector(["--version"], "benign_args") == (["--version"], None)
    assert validate_arg_vector(["--x && calc"], "benign_args")[0] is None
    assert validate_arg_vector([], "benign_args")[0] is None


def test_qualification_verdict_aggregation_semantics() -> None:
    def _res(req_id: str, verdict: RequirementVerdict, mandatory: bool = True) -> RequirementResult:
        return RequirementResult(
            requirement_id=req_id,
            requirement_version="1.0.0",
            level=RequirementLevel.L2_CATEGORY,
            mandatory=mandatory,
            adapter_type="ulvo_cli",
            check_kind="k",
            verdict=verdict,
        )

    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.PASSED)], []) == QualificationVerdict.QUALIFIED
    assert (
        aggregate_qualification_verdict(
            [_res("a", RequirementVerdict.PASSED), _res("b", RequirementVerdict.FAILED, mandatory=False)], []
        )
        == QualificationVerdict.QUALIFIED
    )
    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.FAILED)], []) == QualificationVerdict.NOT_QUALIFIED
    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.UNSUPPORTED)], []) == QualificationVerdict.BLOCKED
    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.NOT_EXECUTED)], []) == QualificationVerdict.BLOCKED
    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.ERROR)], []) == QualificationVerdict.ERROR
    assert aggregate_qualification_verdict([_res("a", RequirementVerdict.PASSED)], ["conflict"]) == QualificationVerdict.BLOCKED


def test_additive_sqlite_tables_preserve_existing_projects(tmp_path: Path) -> None:
    db_path = tmp_path / "compat.db"
    db = Database(db_path)
    proj_repo = ProjectRepository(db)
    proj = proj_repo.create(Project(path=tmp_path, name="LegacyProj"))
    cls_repo = ProductClassificationRepository(db)
    cls_repo.upsert(
        ProductClassification(
            project_id=proj.id,
            domains=["software"],
            categories=["software.cli_application"],
            contract={"entrypoint": "demo"},
        )
    )
    db.close()

    db2 = Database(db_path)
    reloaded = ProjectRepository(db2).get_by_id(proj.id)
    assert reloaded is not None and reloaded.id == proj.id
    reloaded_cls = ProductClassificationRepository(db2).get_by_project_id(proj.id)
    assert reloaded_cls is not None and reloaded_cls.contract["entrypoint"] == "demo"
    db2.close()


# --- Phase 1B Trust & Contract Hardening Unit Tests ---


def test_strict_classification_rejects_empty_and_unknown_identifiers() -> None:
    cat = load_default_catalog()
    pid = uuid4()

    with pytest.raises(CatalogError, match="Empty product classification"):
        resolve_qualification_plan(cat, ProductClassification(project_id=pid))

    with pytest.raises(CatalogError, match="Unknown domain"):
        resolve_qualification_plan(
            cat, ProductClassification(project_id=pid, domains=["quantum_bogus"])
        )

    with pytest.raises(CatalogError, match="Unknown product category"):
        resolve_qualification_plan(
            cat, ProductClassification(project_id=pid, categories=["software.nonexistent"])
        )

    with pytest.raises(CatalogError, match="Unknown advertised capability"):
        resolve_qualification_plan(
            cat,
            ProductClassification(
                project_id=pid,
                domains=["software"],
                categories=["software.cli_application"],
                capabilities=["cli.machine_readable_outpt"],  # misspelled capability
            ),
        )


def test_plan_id_determinism_and_change_sensitivity(tmp_path: Path) -> None:
    cat = load_default_catalog()
    pid = uuid4()
    base = ProductClassification(
        project_id=pid,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m demo",
            "benign_args": ["--version"],
            "help_args": ["--help"],
            "invalid_args": ["--bad"],
        },
    )
    p1 = resolve_qualification_plan(cat, base, project_root=tmp_path)
    p2 = resolve_qualification_plan(cat, base, project_root=tmp_path)
    assert p1.plan_id == p2.plan_id
    assert len(p1.plan_id) == 64

    changed_contract = base.model_copy(
        update={"contract": {**base.contract, "benign_args": ["status"]}}
    )
    p3 = resolve_qualification_plan(cat, changed_contract, project_root=tmp_path)
    assert p3.plan_id != p1.plan_id

    changed_cap = base.model_copy(update={"capabilities": ["cli.machine_readable_output"]})
    p4 = resolve_qualification_plan(cat, changed_cap, project_root=tmp_path)
    assert p4.plan_id != p1.plan_id

    p5 = resolve_qualification_plan(cat, base, project_root=tmp_path / "other")
    assert p5.plan_id != p1.plan_id


def test_plan_surfaces_missing_contract_fields_and_identical_benign_invalid_args() -> None:
    cat = load_default_catalog()
    pid = uuid4()
    missing_cls = ProductClassification(
        project_id=pid,
        domains=["software"],
        categories=["software.cli_application"],
        capabilities=["cli.machine_readable_output"],
        contract={"entrypoint": "python -m demo"},
    )
    plan_missing = resolve_qualification_plan(cat, missing_cls)
    assert set(plan_missing.missing_contract_fields) == {
        "benign_args",
        "help_args",
        "invalid_args",
        "json_args",
    }

    same_args_cls = ProductClassification(
        project_id=pid,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m demo",
            "benign_args": ["same"],
            "help_args": ["--help"],
            "invalid_args": ["same"],
        },
    )
    plan_same = resolve_qualification_plan(cat, same_args_cls)
    assert any("benign_args" in issue and "invalid_args" in issue for issue in plan_same.contract_issues)


def test_central_evaluator_blocks_false_positives_and_enforces_bounds() -> None:
    from utavo.execution.qualification_evaluator import evaluate_observation
    from utavo.models.qualification import QualificationObservation

    # 1. Arbitrary noise text must fail cli.help_output
    obs_noise_help = QualificationObservation(
        requirement_id="cli.help_documented",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_cli",
        check_kind="cli.help_output",
        exit_code=0,
        stdout_excerpt="aaaaaaaaaaaaaaaaaaaa",
    )
    assert evaluate_observation(obs_noise_help).verdict == RequirementVerdict.FAILED

    # 2. Crash traceback on invalid invocation must fail cli.invalid_invocation
    obs_crash = QualificationObservation(
        requirement_id="cli.invalid_invocation_nonzero",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_cli",
        check_kind="cli.invalid_invocation",
        exit_code=1,
        stderr_excerpt="Traceback (most recent call last):\n  File 'x.py'\nRuntimeError: boom",
    )
    assert evaluate_observation(obs_crash).verdict == RequirementVerdict.FAILED

    # 3. Timeout must produce ERROR
    obs_timeout = QualificationObservation(
        requirement_id="cli.benign_invocation_succeeds",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_cli",
        check_kind="cli.benign_invocation",
        timed_out=True,
        launch_error="Invocation timed out after 1.0s and was terminated.",
    )
    assert evaluate_observation(obs_timeout).verdict == RequirementVerdict.ERROR

    # 4. Entrypoint outside ULVO env must fail
    obs_outside = QualificationObservation(
        requirement_id="cli.entrypoint_available",
        requirement_version="1.0.0",
        level=RequirementLevel.L2_CATEGORY,
        mandatory=True,
        adapter_type="ulvo_cli",
        check_kind="cli.entrypoint",
        exit_code=0,
        extra={"resolved_entrypoint": "C:\\Windows\\System32\\cmd.exe", "within_ulvo_env": False},
    )
    assert evaluate_observation(obs_outside).verdict == RequirementVerdict.FAILED


def test_additive_sqlite_migration_on_pre_phase1b_database(tmp_path: Path) -> None:
    import sqlite3
    from datetime import datetime
    from utavo.persistence.repositories.qualification_repository import QualificationRunRepository

    db_path = tmp_path / "pre_phase1b.db"
    conn = sqlite3.connect(str(db_path))
    proj_id = str(uuid4())
    run_id = str(uuid4())
    now = datetime.now().isoformat()
    conn.executescript(
        """
        CREATE TABLE projects (
            id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, name TEXT,
            registered_at TEXT NOT NULL, updated_at TEXT NOT NULL, metadata TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE qualification_runs (
            id TEXT PRIMARY KEY, run_kind TEXT NOT NULL DEFAULT 'qualification',
            project_id TEXT NOT NULL, catalog_version TEXT NOT NULL, catalog_hash TEXT NOT NULL,
            profile_ids TEXT NOT NULL DEFAULT '[]', verdict TEXT NOT NULL,
            approved INTEGER NOT NULL DEFAULT 0, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
            duration_ms REAL NOT NULL DEFAULT 0.0, runtime_identity TEXT NOT NULL,
            results TEXT NOT NULL DEFAULT '[]', conflicts TEXT NOT NULL DEFAULT '[]',
            evidence_dir TEXT, ulvo_meta TEXT NOT NULL DEFAULT '{}', notes TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO projects VALUES (?, ?, ?, ?, ?, '{}')",
        (proj_id, str(tmp_path), "Pre1BProj", now, now),
    )
    conn.execute(
        """
        INSERT INTO qualification_runs VALUES (
            ?, 'qualification', ?, '1.0.0', 'abc123', '["software.cli_application"]',
            'qualified', 1, ?, ?, 12.5, '{"runner_name":"ulvo_cli"}', '[]', '[]', NULL, '{}', NULL
        )
        """,
        (run_id, proj_id, now, now),
    )
    conn.commit()
    conn.close()

    # Open with Phase 1B Database -> additive ALTER TABLE migration must run cleanly
    db = Database(db_path)
    run_repo = QualificationRunRepository(db)
    loaded = run_repo.get_by_id(UUID(run_id))
    assert loaded is not None
    assert str(loaded.id) == run_id
    assert loaded.plan_id is None
    assert loaded.provenance is None
    assert loaded.observations == []

    # Verify columns exist
    cols = {r[1] for r in db.connect().execute("PRAGMA table_info(qualification_runs)").fetchall()}
    assert {"plan_id", "provenance", "observations"}.issubset(cols)
    db.close()
