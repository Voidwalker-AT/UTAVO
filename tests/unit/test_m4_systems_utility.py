"""Milestone 4 unit tests for systems.utility qualification."""

from utavo.catalog.loader import load_default_catalog
from utavo.execution.systems_utility_reference import evaluate_systems_utility_observations
from utavo.models.qualification import RequirementVerdict


def test_systems_utility_profile_registered():
    cat = load_default_catalog()
    prof = cat.get_profile("systems.utility")
    assert prof.domain == "systems"
    assert len(prof.mandatory_requirement_ids) == 5
    assert "systems.utility.disposable_fs_safety" in prof.mandatory_requirement_ids
    assert "systems.utility.owned_child_cleanup" in prof.mandatory_requirement_ids


def test_systems_utility_evaluator_verdicts():
    v, _, _ = evaluate_systems_utility_observations(
        "systems.disposable_fs_safety",
        {"exit_code": 0, "within_boundary": True, "output_exists": True},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_systems_utility_observations(
        "systems.disposable_fs_safety",
        {"exit_code": 0, "within_boundary": True, "output_exists": False},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_systems_utility_observations(
        "systems.deterministic_exit_codes",
        {"valid_exit_code": 0, "invalid_exit_code": 2, "invalid_stderr": "ERROR: bad arg"},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_systems_utility_observations(
        "systems.deterministic_exit_codes",
        {"valid_exit_code": 0, "invalid_exit_code": 0, "invalid_stderr": ""},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_systems_utility_observations(
        "systems.idempotent_repeat_execution",
        {"first_exit_code": 0, "second_exit_code": 0, "digests_match": True},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_systems_utility_observations(
        "systems.idempotent_repeat_execution",
        {"first_exit_code": 0, "second_exit_code": 0, "digests_match": False},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_systems_utility_observations(
        "systems.owned_child_cleanup",
        {"exit_code": 0, "lingering_child_alive": False},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_systems_utility_observations(
        "systems.owned_child_cleanup",
        {"exit_code": 0, "lingering_child_alive": True},
    )
    assert v == RequirementVerdict.FAILED
