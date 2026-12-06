"""Milestone 3 unit tests for desktop application and background service lifecycle qualification."""

from utavo.catalog.loader import load_default_catalog
from utavo.execution.lifecycle_reference import evaluate_lifecycle_observations
from utavo.models.qualification import RequirementVerdict


def test_lifecycle_profiles_registered_in_catalog():
    cat = load_default_catalog()
    desktop_prof = cat.get_profile("software.desktop_application")
    service_prof = cat.get_profile("software.background_service")

    assert desktop_prof.domain == "software"
    assert service_prof.domain == "software"

    assert "universal.ulvo_runtime_resolvable" in desktop_prof.mandatory_requirement_ids
    assert "lifecycle.desktop.startup_and_readiness" in desktop_prof.mandatory_requirement_ids
    assert "lifecycle.desktop.controlled_shutdown" in desktop_prof.mandatory_requirement_ids
    assert "lifecycle.desktop.invalid_config_handling" in desktop_prof.mandatory_requirement_ids

    assert "universal.ulvo_runtime_resolvable" in service_prof.mandatory_requirement_ids
    assert "lifecycle.service.startup_and_readiness" in service_prof.mandatory_requirement_ids
    assert "lifecycle.service.health_observation" in service_prof.mandatory_requirement_ids
    assert "lifecycle.service.graceful_shutdown_and_cleanup" in service_prof.mandatory_requirement_ids
    assert "lifecycle.service.restart_recovery" in service_prof.mandatory_requirement_ids


def test_lifecycle_reference_evaluator_checks_and_failures():
    v, _, _ = evaluate_lifecycle_observations("lifecycle.startup_and_readiness", {"pid": 1234, "ready": True})
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_lifecycle_observations("lifecycle.startup_and_readiness", {"pid": 1234, "ready": False})
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_lifecycle_observations("lifecycle.health_observation", {"healthy": True})
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_lifecycle_observations("lifecycle.health_observation", {"healthy": False})
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.controlled_shutdown",
        {"shutdown_ok": True, "cleaned_up": True},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.controlled_shutdown",
        {"shutdown_ok": False, "cleaned_up": False},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.invalid_config",
        {"exit_code": 2, "stderr": "ERROR: invalid config"},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.invalid_config",
        {"exit_code": 0, "stderr": ""},
    )
    assert v == RequirementVerdict.FAILED

    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.restart_recovery",
        {"restarted_ready": True, "cleaned_up": True, "new_pid": 5678, "old_pid": 1234},
    )
    assert v == RequirementVerdict.PASSED
    v, _, _ = evaluate_lifecycle_observations(
        "lifecycle.restart_recovery",
        {"restarted_ready": False, "cleaned_up": False},
    )
    assert v == RequirementVerdict.FAILED
