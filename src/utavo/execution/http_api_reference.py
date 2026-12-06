"""Independent central reference evaluator and loopback safety validator for HTTP API qualification."""

import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..models.qualification import RequirementVerdict

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_loopback_url(url: str) -> Tuple[bool, str]:
    """Ensure a URL uses http(s) and targets strictly a loopback address (never public/external)."""
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        return False, f"Malformed URL: {exc}"
    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported URL scheme {parsed.scheme!r}; only http/https allowed."
    if parsed.username or parsed.password:
        return False, "URL userinfo/credentials are not permitted."
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        return False, f"Non-loopback destination rejected: host={host!r} (only loopback hosts permitted)."
    return True, "ok"


def validate_redirect_location(location: Optional[str]) -> Tuple[bool, str]:
    """Reject any HTTP 3xx redirect pointing to a non-loopback host (including protocol-relative //host)."""
    if not location:
        return True, "no redirect"
    if location.startswith("//"):
        return False, f"Protocol-relative redirect rejected: {location!r}"
    if location.startswith("/"):
        return True, "relative redirect"
    return is_loopback_url(location)


def evaluate_http_api_observations(
    check_kind: str,
    observed: Dict[str, Any],
) -> Tuple[RequirementVerdict, str, Dict[str, Any]]:
    """Centrally evaluate raw HTTP observations collected by UlvoHttpApiAdapter."""
    if not isinstance(observed, dict):
        return RequirementVerdict.ERROR, "Malformed HTTP observation payload.", {}

    if observed.get("blocked_reason"):
        return RequirementVerdict.BLOCKED, str(observed["blocked_reason"]), observed
    if observed.get("timed_out"):
        return RequirementVerdict.FAILED, f"HTTP request timed out: {observed.get('error', 'timeout')}", observed
    if observed.get("error"):
        return RequirementVerdict.FAILED, f"HTTP transport/service error: {observed['error']}", observed

    if check_kind == "http.api.availability":
        status = observed.get("status")
        if status == 200:
            return RequirementVerdict.PASSED, "Health endpoint returned HTTP 200.", observed
        return RequirementVerdict.FAILED, f"Expected health HTTP 200, observed {status}.", observed

    if check_kind == "http.api.valid_get_and_content_type":
        status = observed.get("status")
        ctype = (observed.get("content_type") or "").lower()
        body = observed.get("body", "")
        if status != 200:
            return RequirementVerdict.FAILED, f"Expected GET HTTP 200, observed {status}.", observed
        if "application/json" not in ctype:
            return RequirementVerdict.FAILED, f"Expected application/json Content-Type, observed {ctype!r}.", observed
        try:
            json.loads(body)
        except (TypeError, json.JSONDecodeError) as exc:
            return RequirementVerdict.FAILED, f"Response body is not valid JSON: {exc}", observed
        return RequirementVerdict.PASSED, "Valid GET returned HTTP 200 with valid JSON body.", observed

    if check_kind == "http.api.invalid_input_rejection":
        cases: List[Dict[str, Any]] = observed.get("cases", [])
        if not cases:
            return RequirementVerdict.ERROR, "No invalid-input probe cases recorded.", observed
        bad = [c for c in cases if c.get("status") not in (400, 422)]
        if bad:
            return (
                RequirementVerdict.FAILED,
                f"Invalid input not rejected with 400/422: {[(c.get('case_id'), c.get('status')) for c in bad]}",
                observed,
            )
        return RequirementVerdict.PASSED, "All invalid-input probes rejected with HTTP 400/422.", observed

    if check_kind == "http.api.missing_resource":
        status = observed.get("status")
        if status == 404:
            return RequirementVerdict.PASSED, "Missing resource path returned HTTP 404.", observed
        return RequirementVerdict.FAILED, f"Expected HTTP 404 for missing resource, observed {status}.", observed

    if check_kind == "http.api.state_consistency":
        post_status = observed.get("post_status")
        get_status = observed.get("get_status")
        expected_id = observed.get("expected_item_id")
        expected_val = observed.get("expected_item_value")
        get_body = observed.get("get_body", "")
        if post_status not in (200, 201):
            return RequirementVerdict.FAILED, f"POST create failed with HTTP {post_status}.", observed
        if get_status != 200:
            return RequirementVerdict.FAILED, f"Follow-up GET failed with HTTP {get_status}.", observed
        try:
            parsed = json.loads(get_body)
        except (TypeError, json.JSONDecodeError) as exc:
            return RequirementVerdict.FAILED, f"Follow-up GET body invalid JSON: {exc}", observed
        blob = json.dumps(parsed)
        if str(expected_id) not in blob or str(expected_val) not in blob:
            return (
                RequirementVerdict.FAILED,
                f"Follow-up GET did not reflect created item ({expected_id}={expected_val}).",
                observed,
            )
        return RequirementVerdict.PASSED, "Created seeded item independently verified via follow-up GET.", observed

    if check_kind == "http.api.redirect_and_timeout_safety":
        status = observed.get("status")
        loc = observed.get("location")
        if status in (301, 302, 303, 307, 308):
            ok, reason = validate_redirect_location(loc)
            if not ok:
                return RequirementVerdict.FAILED, f"Unsafe redirect detected: {reason}", observed
        return RequirementVerdict.PASSED, "Response bounded within timeout with no external redirect.", observed

    return RequirementVerdict.UNSUPPORTED, f"Unsupported HTTP API check_kind: {check_kind!r}", observed
