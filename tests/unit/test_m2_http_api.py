"""Unit & catalog self-verification tests for Milestone 2: networking.http_api qualification."""

import json
from pathlib import Path

from utavo.catalog.loader import load_default_catalog
from utavo.execution.http_api_reference import (
    evaluate_http_api_observations,
    is_loopback_url,
    validate_redirect_location,
)
from utavo.models.qualification import RequirementVerdict


def test_http_api_catalog_and_loopback_validation():
    cat = load_default_catalog()
    prof = cat.get_profile("networking.http_api")
    assert prof.domain == "networking"
    assert len(prof.mandatory_requirement_ids) == 7

    assert is_loopback_url("http://127.0.0.1:8080")[0] is True
    assert is_loopback_url("http://localhost:9000")[0] is True
    assert is_loopback_url("https://example.com")[0] is False
    assert is_loopback_url("http://192.168.1.5:8080")[0] is False
    assert is_loopback_url("file:///etc/passwd")[0] is False
    assert validate_redirect_location("https://evil.example/steal")[0] is False
    assert validate_redirect_location("/local/path")[0] is True
    assert validate_redirect_location("http://127.0.0.1:8080/ok")[0] is True


def test_http_api_reference_evaluator_positive_and_negative_self_verification():
    # Positive observations pass
    assert evaluate_http_api_observations("http.api.availability", {"status": 200})[0] == RequirementVerdict.PASSED
    assert evaluate_http_api_observations(
        "http.api.valid_get_and_content_type",
        {"status": 200, "content_type": "application/json; charset=utf-8", "body": '{"items": []}'},
    )[0] == RequirementVerdict.PASSED
    assert evaluate_http_api_observations(
        "http.api.invalid_input_rejection",
        {"cases": [{"case_id": "bad_json", "status": 400}, {"case_id": "empty", "status": 422}]},
    )[0] == RequirementVerdict.PASSED
    assert evaluate_http_api_observations("http.api.missing_resource", {"status": 404})[0] == RequirementVerdict.PASSED
    assert evaluate_http_api_observations(
        "http.api.state_consistency",
        {
            "post_status": 201,
            "get_status": 200,
            "expected_item_id": "id1",
            "expected_item_value": "v1",
            "get_body": json.dumps({"items": [{"id": "id1", "value": "v1"}]}),
        },
    )[0] == RequirementVerdict.PASSED
    assert evaluate_http_api_observations("http.api.redirect_and_timeout_safety", {"status": 200})[0] == RequirementVerdict.PASSED

    # Negative / defective observations fail
    assert evaluate_http_api_observations("http.api.availability", {"status": 503})[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations(
        "http.api.valid_get_and_content_type",
        {"status": 200, "content_type": "text/plain", "body": "not json"},
    )[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations(
        "http.api.invalid_input_rejection",
        {"cases": [{"case_id": "bad_json", "status": 200}]},
    )[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations("http.api.missing_resource", {"status": 200})[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations(
        "http.api.state_consistency",
        {"post_status": 201, "get_status": 200, "expected_item_id": "id1", "expected_item_value": "v1", "get_body": '{"items": []}'},
    )[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations(
        "http.api.redirect_and_timeout_safety",
        {"status": 302, "location": "https://external.example.com/phish"},
    )[0] == RequirementVerdict.FAILED
    assert evaluate_http_api_observations(
        "http.api.redirect_and_timeout_safety",
        {"timed_out": True, "error": "read timed out"},
    )[0] == RequirementVerdict.FAILED
