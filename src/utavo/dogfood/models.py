"""UTAVO Dogfood Engine — foundational domain models, schema, and validation."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DOGFOOD_SCHEMA_VERSION = 1

SUPPORTED_TARGET_KINDS = frozenset({"cli_application", "desktop_application", "http_service", "hybrid_application"})
SUPPORTED_INTERACTION_PROVIDERS = frozenset({"cli", "desktop", "http"})
SUPPORTED_RUNTIME_PROVIDERS = frozenset({"auto", "native", "ulvo"})
SUPPORTED_DESKTOP_BACKENDS = frozenset({"auto", "uia", "webview2_cdp", "hybrid"})
SUPPORTED_NETWORK_MODES = frozenset({"disabled", "loopback_only", "explicitly_approved"})
SUPPORTED_RECORDING_LEVELS = frozenset({"standard", "detailed", "diagnostic"})
SUPPORTED_SESSION_MODES = frozenset({"qualification", "observation_only"})
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SUPPORTED_CAPTURE_SCOPES = frozenset({"target_window", "webview2_content", "target_region"})


def is_valid_sha256(value: Optional[str]) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX_RE.match(value.strip()))

SUPPORTED_ACTIONS = frozenset({
    "run_command", "launch_process", "wait_for_exit", "terminate_process",
    "launch_application", "attach_application", "restart_application",
    "discover_windows", "discover_hidden_windows", "activate_application", "inspect_window", "observe_windows", "observe_pointer", "enumerate_controls", "find_control",
    "move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover",
    "read_control_state", "activate_control", "click", "focus",
    "enter_text", "type_text", "send_keys", "scroll", "select", "select_option",
    "navigate_view", "wait_for_state", "detect_error_dialogs",
    "capture_screenshot", "observe_text", "clipboard_read", "clipboard_write",
    "resize_window", "minimize_window", "restore_window",
    "close_application", "wait_for_control_value", "observe_scrollback", "http_request", "write_disposable_file", "sleep", "observe_state",
    "wait_for_control_value", "observe_scrollback",
})

DESKTOP_ONLY_ACTIONS = frozenset({
    "launch_application", "attach_application", "restart_application",
    "discover_windows", "discover_hidden_windows", "activate_application", "inspect_window", "observe_windows", "observe_pointer",
    "move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover", "enumerate_controls", "find_control",
    "read_control_state", "activate_control", "click", "focus",
    "enter_text", "type_text", "send_keys", "scroll", "select", "select_option",
    "navigate_view", "wait_for_state", "detect_error_dialogs",
    "capture_screenshot", "observe_text", "clipboard_read", "clipboard_write",
    "resize_window", "minimize_window", "restore_window",
    "close_application",
})

HTTP_ONLY_ACTIONS = frozenset({"http_request"})
MUTATING_ACTIONS = frozenset({
    "write_disposable_file", "activate_control", "click",
    "move_pointer", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover", "enter_text", "type_text",
    "send_keys", "scroll", "select", "select_option", "navigate_view",
    "clipboard_write", "resize_window", "minimize_window", "restore_window", "activate_application",
    "restart_application", "http_request",
})

SUPPORTED_ASSERTIONS = frozenset({
    "process_exists", "process_exited", "process_tree_healthy", "exit_code_equals",
    "window_exists", "window_bounds_changed", "control_exists", "control_state_equals",
    "visible_text_contains", "visible_text_not_contains",
    "ocr_text_contains", "ocr_text_not_contains",
    "visual_changed", "visual_unchanged", "template_matches", "screenshot_valid",
    "clipboard_equals", "clipboard_contains",
    "file_exists", "file_not_exists", "file_hash_equals", "file_unchanged",
    "directory_unchanged", "json_field_equals", "json_schema_matches", "database_record_exists",
    "persisted_state_equals", "http_status_equals", "target_version_equals",
    "resource_count_equals", "resource_identity_matches", "cli_command_equals",
    "no_unexpected_child_process", "no_unauthorized_fs_changes", "no_residual_owned_session",
    "scrollback_lines_observed",
    "overlay_window_present", "focus_preserved", "window_topology_matches",
    "pointer_in_region", "pointer_origin_matches", "no_stuck_input_state",
    "scroll_position_changed", "drag_effect_observed", "hover_effect_observed",
})

SCREENSHOT_PRODUCING_ACTIONS = frozenset({"capture_screenshot"})

ASSERTION_REQUIRED_STEP_ACTIONS: Dict[str, frozenset] = {
    "screenshot_valid": SCREENSHOT_PRODUCING_ACTIONS,
    "template_matches": SCREENSHOT_PRODUCING_ACTIONS,
    "ocr_text_contains": frozenset({"capture_screenshot", "observe_text"}),
    "ocr_text_not_contains": frozenset({"capture_screenshot", "observe_text"}),
    "control_state_equals": frozenset({
        "read_control_state", "find_control", "wait_for_control_value",
        "wait_for_state", "inspect_window", "activate_control",
        "enter_text", "select_option",
    }),
    "clipboard_equals": frozenset({"clipboard_read"}),
    "clipboard_contains": frozenset({"clipboard_read"}),
    "window_bounds_changed": frozenset({
        "resize_window", "minimize_window", "restore_window",
        "inspect_window", "observe_windows",
    }),
    "scrollback_lines_observed": frozenset({"observe_scrollback"}),
    "http_status_equals": frozenset({"http_request"}),
}

ASSERTION_PAIR_STEP_ACTIONS: Dict[str, frozenset] = {
    "visual_changed": SCREENSHOT_PRODUCING_ACTIONS,
    "visual_unchanged": SCREENSHOT_PRODUCING_ACTIONS,
}

ASSERTION_OPTIONAL_STEP_ACTIONS: Dict[str, frozenset] = {
    "exit_code_equals": frozenset({
        "run_command", "launch_process", "wait_for_exit",
        "launch_application", "close_application",
    }),
    "control_exists": frozenset({
        "read_control_state", "find_control", "enumerate_controls",
        "wait_for_control_value", "wait_for_state", "inspect_window",
    }),
    "visible_text_contains": frozenset({
        "run_command", "observe_text", "read_control_state", "find_control",
        "inspect_window", "observe_state", "observe_scrollback", "http_request",
    }),
    "visible_text_not_contains": frozenset({
        "run_command", "observe_text", "read_control_state", "find_control",
        "inspect_window", "observe_state", "observe_scrollback", "http_request",
    }),
    "overlay_window_present": frozenset({
        "observe_windows", "discover_windows", "inspect_window",
        "launch_application", "attach_application", "focus",
        "click", "send_keys", "type_text",
    }),
    "focus_preserved": frozenset({
        "observe_windows", "discover_windows", "inspect_window",
        "launch_application", "attach_application", "focus",
        "click", "send_keys", "type_text",
    }),
    "window_topology_matches": frozenset({
        "observe_windows", "discover_windows", "inspect_window",
        "launch_application", "attach_application", "focus",
    }),
    "pointer_in_region": frozenset({
        "observe_pointer", "move_pointer", "click", "right_click",
        "double_click", "mouse_down", "mouse_up", "drag", "hover",
        "scroll", "focus",
    }),
    "pointer_origin_matches": frozenset({
        "observe_pointer", "move_pointer", "click", "right_click",
        "double_click", "mouse_down", "mouse_up", "drag", "hover",
        "scroll", "focus",
    }),
    "no_stuck_input_state": frozenset({
        "observe_pointer", "move_pointer", "click", "right_click",
        "double_click", "mouse_down", "mouse_up", "drag", "hover",
        "scroll", "focus",
    }),
    "scroll_position_changed": frozenset({"scroll", "observe_pointer", "observe_scrollback"}),
    "drag_effect_observed": frozenset({"drag", "observe_pointer"}),
    "hover_effect_observed": frozenset({"hover", "move_pointer", "observe_pointer"}),
}

FILE_PATH_ASSERTIONS = frozenset({
    "file_exists", "file_not_exists", "file_hash_equals",
    "file_unchanged", "directory_unchanged",
})

SELECTOR_ALLOWED_KEYS = frozenset({
    "role", "name", "automation_id", "text", "css", "control_type", "class_name",
    "index", "window_title", "rel_x", "rel_y", "region",
})
MAX_SCENARIO_TIMEOUT_SECONDS = 3600.0
MAX_STEP_TIMEOUT_SECONDS = 900.0


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_sha256_json(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class DogfoodVerdict(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    NOT_EXECUTED = "NOT_EXECUTED"


class RunLifecycleState(str, Enum):
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    CANCELLING = "CANCELLING"
    CANCELLED = "CANCELLED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    TIMED_OUT = "TIMED_OUT"
    INTERRUPTED = "INTERRUPTED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


TERMINAL_LIFECYCLE_STATES = frozenset({
    RunLifecycleState.CANCELLED.value,
    RunLifecycleState.COMPLETED.value,
    RunLifecycleState.FAILED.value,
    RunLifecycleState.BLOCKED.value,
    RunLifecycleState.TIMED_OUT.value,
    RunLifecycleState.INTERRUPTED.value,
})


class ProcessOwnershipKind(str, Enum):
    UTAVO_CREATED = "UTAVO_CREATED"
    PREEXISTING_ATTACHED = "PREEXISTING_ATTACHED"
    DAEMON_CREATED_WORKER = "DAEMON_CREATED_WORKER"
    REUSED_APPLICATION = "REUSED_APPLICATION"
    SHARED_WINDOW = "SHARED_WINDOW"
    UNKNOWN = "UNKNOWN"


class ProcessDisposition(str, Enum):
    DETACHED = "DETACHED"
    KEPT_ALIVE = "KEPT_ALIVE"
    GRACEFULLY_CLOSED = "GRACEFULLY_CLOSED"
    TERMINATED_AUTHORIZED = "TERMINATED_AUTHORIZED"
    CLEANUP_PENDING = "CLEANUP_PENDING"
    CLEANUP_FAILED = "CLEANUP_FAILED"
    CLEANUP_UNCONFIRMED = "CLEANUP_UNCONFIRMED"
    PID_REUSED_SKIPPED = "PID_REUSED_SKIPPED"
    ALREADY_EXITED = "ALREADY_EXITED"


class CleanupState(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    CLEANUP_CONFIRMED = "CLEANUP_CONFIRMED"
    KEPT_ALIVE = "KEPT_ALIVE"
    DETACHED = "DETACHED"
    CLEANUP_UNCONFIRMED = "CLEANUP_UNCONFIRMED"
    CLEANUP_FAILED = "CLEANUP_FAILED"


TERMINAL_VALID_CLEANUP_STATES = frozenset({
    CleanupState.CLEANUP_CONFIRMED,
    CleanupState.KEPT_ALIVE,
    CleanupState.DETACHED,
})


class LaunchLane(str, Enum):
    DIRECT_NATIVE_LAUNCH = "DIRECT_NATIVE_LAUNCH"
    ULVO_SOURCE_LAUNCH = "ULVO_SOURCE_LAUNCH"
    FROZEN_PACKAGED_LAUNCH = "FROZEN_PACKAGED_LAUNCH"
    INSTALLED_APPLICATION_LAUNCH = "INSTALLED_APPLICATION_LAUNCH"


SUPPORTED_LAUNCH_LANES = frozenset({lane.value for lane in LaunchLane})


class ActionJournalState(str, Enum):
    PREPARED = "PREPARED"
    INTENT_RECORDED = "INTENT_RECORDED"
    DISPATCHED = "DISPATCHED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    OBSERVED = "OBSERVED"
    RECEIPT_RECORDED = "RECEIPT_RECORDED"
    CANCELLED = "CANCELLED"
    INTERRUPTED = "INTERRUPTED"
    UNKNOWN = "UNKNOWN"


class ProcessLivenessState(str, Enum):
    ALIVE = "ALIVE"
    EXITED = "EXITED"
    UNKNOWN = "UNKNOWN"


class CapabilityStatus(str, Enum):
    VERIFIED_SUPPORTED = "VERIFIED_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    BLOCKED = "BLOCKED"
    DEGRADED = "DEGRADED"


class InteractionAuthorityLevel(str, Enum):
    READ_ONLY = "READ_ONLY"
    APPROVED_INTERACTION = "APPROVED_INTERACTION"
    DISPOSABLE_STATE_MUTATION = "DISPOSABLE_STATE_MUTATION"
    EXPLICIT_USER_AUTHORIZED_MUTATION = "EXPLICIT_USER_AUTHORIZED_MUTATION"


AUTHORITY_RANK: Dict[InteractionAuthorityLevel, int] = {
    InteractionAuthorityLevel.READ_ONLY: 0,
    InteractionAuthorityLevel.APPROVED_INTERACTION: 1,
    InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION: 2,
    InteractionAuthorityLevel.EXPLICIT_USER_AUTHORIZED_MUTATION: 3,
}


class DogfoodTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = "cli_application"
    product: str
    version: Optional[str] = None
    version_constraint: Optional[str] = None
    executable: Optional[str] = None
    executable_sha256: Optional[str] = None
    project_id: Optional[str] = None
    module_id: Optional[str] = None
    repository_path: Optional[str] = None
    working_dir: Optional[str] = None
    args: List[str] = Field(default_factory=list)
    env: Dict[str, str] = Field(default_factory=dict)
    window_title_contains: Optional[str] = None
    base_url: Optional[str] = None
    activation_mode: Literal["auto", "launch_arg", "window_show", "hotkey", "command", "none"] = "auto"
    activation_args: List[str] = Field(default_factory=list)
    activation_hotkey: Optional[str] = None
    activation_command: List[str] = Field(default_factory=list)
    activation_window_title_contains: Optional[str] = None
    activation_timeout_seconds: float = 10.0


class DogfoodExecutionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str = "cli"
    runtime_provider: str = "native"
    desktop_backend: str = "auto"
    timeout_seconds: float = 120.0
    step_timeout_seconds: float = 30.0
    required_capabilities: List[str] = Field(default_factory=list)
    cdp_port: Optional[int] = None
    session_mode: Literal["qualification", "observation_only"] = "qualification"
    launch_lane: Optional[LaunchLane] = None
    ulvo_bin: Optional[str] = None
    ulvo_project_root: Optional[str] = None


class DogfoodScope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    authority_level: InteractionAuthorityLevel = InteractionAuthorityLevel.READ_ONLY
    target_source_mutation: bool = False
    disposable_state_required: bool = True
    network: str = "disabled"
    allowed_paths: List[str] = Field(default_factory=list)
    protected_paths: List[str] = Field(default_factory=list)


class DogfoodSelector(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Optional[str] = None
    name: Optional[str] = None
    automation_id: Optional[str] = None
    text: Optional[str] = None
    css: Optional[str] = None
    control_type: Optional[str] = None
    class_name: Optional[str] = None
    window_title: Optional[str] = None
    index: Optional[int] = None
    rel_x: Optional[int] = None
    rel_y: Optional[int] = None
    region: Optional[Dict[str, Any]] = None

    def is_empty(self) -> bool:
        return not any(
            v is not None and (not isinstance(v, str) or v.strip() != "")
            for v in (
                self.role, self.name, self.automation_id, self.text, self.css,
                self.control_type, self.class_name, self.window_title,
                self.rel_x, self.rel_y, self.region,
            )
        )


class DogfoodStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    action: str
    description: str = ""
    qualification_scope: str = "operational"
    claimed_capabilities: List[str] = Field(default_factory=list)
    phase: Literal["setup", "operation"] = "operation"
    command: Optional[List[str]] = None
    selector: Optional[DogfoodSelector] = None
    value: Optional[str] = None
    params: Dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: Optional[float] = None
    continue_on_error: bool = False
    expected_exit_code: Optional[int] = None


class DogfoodAssertion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    type: str
    description: str = ""
    channel: str = "independent"
    target: Optional[str] = None
    selector: Optional[DogfoodSelector] = None
    expected: Any = None
    params: Dict[str, Any] = Field(default_factory=dict)
    meaningful: bool = True


class DogfoodEvidencePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recording_level: Literal["standard", "detailed", "diagnostic"] = "standard"
    capture_screenshots: bool = True
    require_screenshots: bool = False
    required_screenshot_scope: Literal["any", "target_window", "webview2_content", "target_region"] = "target_window"
    capture_before_after_screenshots: bool = True
    capture_failure_screenshot: bool = True
    capture_stdout_stderr: bool = True
    capture_control_tree: bool = False
    capture_process_observations: bool = True
    deduplicate_screenshots: bool = True
    max_screenshots: int = 60
    max_log_bytes: int = 262_144
    max_evidence_bytes: int = 100_000_000
    redact_secrets: bool = True


class DogfoodCleanupPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    close_owned_application: bool = True
    terminate_descendants: bool = True
    remove_owned_disposable_state: bool = True
    preserve_evidence_on_failure: bool = True


class DogfoodScenario(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = DOGFOOD_SCHEMA_VERSION
    id: str
    name: str
    description: str = ""
    target: DogfoodTarget
    execution: DogfoodExecutionConfig = Field(default_factory=DogfoodExecutionConfig)
    scope: DogfoodScope = Field(default_factory=DogfoodScope)
    preconditions: List[Dict[str, Any]] = Field(default_factory=list)
    setup_steps: List[DogfoodStep] = Field(default_factory=list)
    steps: List[DogfoodStep] = Field(default_factory=list)
    assertions: List[DogfoodAssertion] = Field(default_factory=list)
    evidence: DogfoodEvidencePolicy = Field(default_factory=DogfoodEvidencePolicy)
    cleanup: DogfoodCleanupPolicy = Field(default_factory=DogfoodCleanupPolicy)
    approval_required: bool = True
    tags: List[str] = Field(default_factory=list)
    source_origin: str = "manual"

    def canonical_dict(self) -> Dict[str, Any]:
        return self.model_dump(mode="json")

    def canonical_json(self) -> str:
        return json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def compute_hash(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


class ProviderIdentity(BaseModel):
    interaction_provider: str
    interaction_backend: str = "default"
    runtime_provider: str = "native"
    runtime_version: Optional[str] = None
    host_platform: str = ""
    interactive_desktop_available: bool = False
    uia_available: bool = False
    webview2_cdp_supported: bool = False

    def fingerprint(self) -> str:
        return stable_sha256_json({
            "interaction_provider": self.interaction_provider,
            "interaction_backend": self.interaction_backend,
            "runtime_provider": self.runtime_provider,
            "runtime_version": self.runtime_version,
        })


class ProviderCapabilityReport(BaseModel):
    provider: str
    available: bool
    backends: List[str] = Field(default_factory=list)
    supported_actions: List[str] = Field(default_factory=list)
    unsupported_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    details: Dict[str, Any] = Field(default_factory=dict)


class ScenarioApproval(BaseModel):
    approval_id: str
    scenario_id: str
    scenario_hash: str
    target_fingerprint: str
    provider_fingerprint: str
    authority_level: InteractionAuthorityLevel
    approved_by: str
    approved_at: str = Field(default_factory=utc_now_iso)
    approval_binding: str
    valid: bool = True
    notes: str = ""


class StepResult(BaseModel):
    step_id: str
    action: str
    phase: str = "operation"
    verdict: DogfoodVerdict
    provider: Optional[str] = None
    capability: Optional[str] = None
    backend: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    duration_ms: float = 0.0
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    observation: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    screenshot_id: Optional[str] = None


class AssertionResult(BaseModel):
    capability: Optional[str] = None
    evidence_receipt_id: Optional[str] = None
    assertion_id: str
    type: str
    channel: str
    meaningful: bool = True
    verdict: DogfoodVerdict
    expected: Any = None
    actual: Any = None
    message: str = ""
    duration_ms: float = 0.0
    evidence: Dict[str, Any] = Field(default_factory=dict)


class ScreenshotProvenance(BaseModel):
    artifact_id: str
    run_id: str
    scenario_id: str = ""
    step_id: str
    timestamp: str
    pid: Optional[int] = None
    owner_pid: Optional[int] = None
    hwnd: Optional[int] = None
    process_executable: Optional[str] = None
    target_executable_sha256: Optional[str] = None
    process_creation_time: Optional[float] = None
    window_id: Optional[str] = None
    window_title: Optional[str] = None
    window_bounds: Optional[Dict[str, int]] = None
    client_bounds: Optional[Dict[str, int]] = None
    dpi_scale: Optional[float] = None
    occlusion_state: Optional[str] = None
    capture_method: str
    capture_scope: str = "target_window"
    width: int = 0
    height: int = 0
    success: bool = True
    degraded: bool = False
    error: Optional[str] = None
    action_id: Optional[str] = None
    capture_stage: str = "explicit"
    validity_status: str = "valid"
    pixel_decoded: Optional[bool] = None
    decoder_available: Optional[bool] = None
    verification_reason: Optional[str] = None
    deduplicated_from: Optional[str] = None
    file_path: str
    size_bytes: int
    sha256: str


class EvidenceArtifact(BaseModel):
    artifact_id: str
    kind: str
    path: str
    sha256: str
    size_bytes: int
    created_at: str = Field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class CleanupReceipt(BaseModel):
    attempted: bool = False
    succeeded: bool = True
    owned_pids_terminated: List[int] = Field(default_factory=list)
    gracefully_closed_pids: List[int] = Field(default_factory=list)
    kept_alive_pids: List[int] = Field(default_factory=list)
    detached_pids: List[int] = Field(default_factory=list)
    residual_pids: List[int] = Field(default_factory=list)
    unverified_pids: List[int] = Field(default_factory=list)
    pid_reused_skipped: List[int] = Field(default_factory=list)
    process_dispositions: List[Dict[str, Any]] = Field(default_factory=list)
    owned_tree_snapshot: List[Dict[str, Any]] = Field(default_factory=list)
    disposable_paths_removed: List[str] = Field(default_factory=list)
    residual_paths: List[str] = Field(default_factory=list)
    cleanup_mechanism: str = "none"
    close_owned_application_policy: Optional[bool] = None
    terminate_descendants_policy: Optional[bool] = None
    errors: List[str] = Field(default_factory=list)
    cleanup_state: CleanupState = CleanupState.PENDING
    ulvo_session_id: Optional[str] = None
    ulvo_cleanup_verdict: Optional[str] = None
    ulvo_post_close_verified: Optional[bool] = None
    ulvo_close_report: Optional[Dict[str, Any]] = None


class DogfoodRun(BaseModel):
    run_id: str
    scenario_id: str
    scenario_name: str
    scenario_hash: str
    project_id: Optional[str] = None
    module_id: Optional[str] = None
    target_product: str
    target_version: Optional[str] = None
    target_executable: Optional[str] = None
    target_executable_sha256: Optional[str] = None
    expected_executable_sha256: Optional[str] = None
    actual_executable_sha256: Optional[str] = None
    launcher_executable: Optional[str] = None
    launcher_executable_sha256: Optional[str] = None
    launcher_pid: Optional[int] = None
    launched_pid: Optional[int] = None
    child_pids: List[int] = Field(default_factory=list)
    provider_identity: ProviderIdentity
    approval_id: Optional[str] = None
    authority_level: InteractionAuthorityLevel = InteractionAuthorityLevel.READ_ONLY
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: Optional[str] = None
    duration_ms: float = 0.0
    verdict: DogfoodVerdict = DogfoodVerdict.NOT_EXECUTED
    raw_behavioral_verdict: Optional[DogfoodVerdict] = None
    step_results: List[StepResult] = Field(default_factory=list)
    assertion_results: List[AssertionResult] = Field(default_factory=list)
    observations: Dict[str, Any] = Field(default_factory=dict)
    evidence_dir: Optional[str] = None
    evidence_artifacts: List[EvidenceArtifact] = Field(default_factory=list)
    screenshots: List[ScreenshotProvenance] = Field(default_factory=list)
    cleanup_receipt: CleanupReceipt = Field(default_factory=CleanupReceipt)
    errors: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    cancelled: bool = False
    session_mode: str = "qualification"
    recording_level: str = "standard"
    interrupted: bool = False
    evidence_audit: Optional[Dict[str, Any]] = None
    lifecycle_state: RunLifecycleState = RunLifecycleState.COMPLETED
    cleanup_state: CleanupState = CleanupState.PENDING
    launch_lane: Optional[str] = None
    ulvo_session_id: Optional[str] = None
    worker_pid: Optional[int] = None
    worker_pid_creation_time: Optional[str] = None
    cancel_requested_at: Optional[str] = None
    reconciliation_required: bool = False
    reconciliation_summary: Optional[Dict[str, Any]] = None
    preflight_report: Optional[Dict[str, Any]] = None
    launch_diagnostics: Optional[Dict[str, Any]] = None
    application_provenance: Optional[Dict[str, Any]] = None
    crash_events: List[Dict[str, Any]] = Field(default_factory=list)
    four_dimension_verdict: Optional[Dict[str, Any]] = None


class ScenarioValidationIssue(BaseModel):
    code: str
    path: str
    message: str
    severity: Literal["error", "warning"] = "error"


class ScenarioValidationResult(BaseModel):
    valid: bool
    scenario_id: Optional[str] = None
    scenario_hash: Optional[str] = None
    issues: List[ScenarioValidationIssue] = Field(default_factory=list)


class DogfoodRunComparison(BaseModel):
    run_a_id: str
    run_b_id: str
    scenario_match: bool
    scenario_hash_match: bool
    comparable: bool = True
    comparability_status: Literal["COMPARABLE", "NOT_COMPARABLE"] = "COMPARABLE"
    incomparability_reasons: List[str] = Field(default_factory=list)
    verdict_a: DogfoodVerdict
    verdict_b: DogfoodVerdict
    step_diffs: List[Dict[str, Any]] = Field(default_factory=list)
    assertion_diffs: List[Dict[str, Any]] = Field(default_factory=list)
    duration_delta_ms: float = 0.0
    summary: str = ""


def compute_target_fingerprint(target: DogfoodTarget) -> str:
    return stable_sha256_json({
        "kind": target.kind, "product": target.product, "version": target.version,
        "version_constraint": target.version_constraint, "executable": target.executable,
        "executable_sha256": target.executable_sha256, "repository_path": target.repository_path,
        "base_url": target.base_url,
    })


def compute_approval_binding(scenario: DogfoodScenario, provider_fingerprint: str) -> str:
    return stable_sha256_json({
        "scenario_id": scenario.id, "scenario_hash": scenario.compute_hash(),
        "target_fingerprint": compute_target_fingerprint(scenario.target),
        "provider_fingerprint": provider_fingerprint,
        "authority_level": scenario.scope.authority_level.value,
        "target_source_mutation": scenario.scope.target_source_mutation,
        "network": scenario.scope.network,
    })


def validate_scenario_dict(raw: Dict[str, Any]) -> Tuple[Optional[DogfoodScenario], ScenarioValidationResult]:
    issues: List[ScenarioValidationIssue] = []
    if not isinstance(raw, dict):
        return None, ScenarioValidationResult(valid=False, issues=[ScenarioValidationIssue(code="invalid_root", path="$", message="Scenario must be a JSON object")])
    if raw.get("schema_version") != DOGFOOD_SCHEMA_VERSION:
        issues.append(ScenarioValidationIssue(code="unsupported_schema_version", path="$.schema_version", message=f"Expected schema_version={DOGFOOD_SCHEMA_VERSION}, got {raw.get('schema_version')!r}"))
    for req_field in ("id", "name", "target"):
        if not raw.get(req_field):
            issues.append(ScenarioValidationIssue(code="missing_required_field", path=f"$.{req_field}", message=f"Missing required field '{req_field}'"))
    for list_key in ("setup_steps", "steps"):
        raw_steps = raw.get(list_key) or []
        if isinstance(raw_steps, list):
            for idx, st in enumerate(raw_steps):
                if isinstance(st, dict) and isinstance(st.get("selector"), dict):
                    unknown_keys = set(st["selector"].keys()) - SELECTOR_ALLOWED_KEYS
                    if unknown_keys:
                        issues.append(ScenarioValidationIssue(code="invalid_selector_keys", path=f"$.{list_key}[{idx}].selector", message=f"Unknown selector keys: {sorted(unknown_keys)}"))
    if issues:
        return None, ScenarioValidationResult(valid=False, issues=issues)
    try:
        scenario = DogfoodScenario.model_validate(raw)
    except ValidationError as exc:
        parse_issues: List[ScenarioValidationIssue] = []
        for err in exc.errors():
            loc_parts = [str(p) for p in err.get("loc", ())]
            jpath = "$." + ".".join(loc_parts) if loc_parts else "$"
            code = "unknown_field" if err.get("type") == "extra_forbidden" else str(err.get("type", "schema_parse_error"))
            parse_issues.append(ScenarioValidationIssue(code=code, path=jpath, message=str(err.get("msg", exc))))
        return None, ScenarioValidationResult(valid=False, issues=parse_issues)
    except Exception as exc:
        return None, ScenarioValidationResult(valid=False, issues=[ScenarioValidationIssue(code="schema_parse_error", path="$", message=str(exc))])

    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$", scenario.id):
        issues.append(ScenarioValidationIssue(code="invalid_scenario_id", path="$.id", message="Invalid scenario id format"))
    if scenario.target.kind not in SUPPORTED_TARGET_KINDS:
        issues.append(ScenarioValidationIssue(code="invalid_target_kind", path="$.target.kind", message=f"Unsupported target.kind '{scenario.target.kind}'"))
    if scenario.execution.provider not in SUPPORTED_INTERACTION_PROVIDERS:
        issues.append(ScenarioValidationIssue(code="invalid_provider", path="$.execution.provider", message=f"Unsupported provider '{scenario.execution.provider}'"))
    if scenario.execution.runtime_provider not in SUPPORTED_RUNTIME_PROVIDERS:
        issues.append(ScenarioValidationIssue(code="invalid_runtime_provider", path="$.execution.runtime_provider", message=f"Unsupported runtime_provider '{scenario.execution.runtime_provider}'"))
    if scenario.execution.desktop_backend not in SUPPORTED_DESKTOP_BACKENDS:
        issues.append(ScenarioValidationIssue(code="invalid_desktop_backend", path="$.execution.desktop_backend", message=f"Unsupported desktop_backend '{scenario.execution.desktop_backend}'"))
    if not (0.5 <= scenario.execution.timeout_seconds <= MAX_SCENARIO_TIMEOUT_SECONDS):
        issues.append(ScenarioValidationIssue(code="invalid_timeout", path="$.execution.timeout_seconds", message=f"timeout_seconds must be between 0.5 and {MAX_SCENARIO_TIMEOUT_SECONDS}"))
    if not (0.2 <= scenario.execution.step_timeout_seconds <= MAX_STEP_TIMEOUT_SECONDS):
        issues.append(ScenarioValidationIssue(code="invalid_step_timeout", path="$.execution.step_timeout_seconds", message=f"step_timeout_seconds must be between 0.2 and {MAX_STEP_TIMEOUT_SECONDS}"))
    if scenario.scope.network not in SUPPORTED_NETWORK_MODES:
        issues.append(ScenarioValidationIssue(code="invalid_network_scope", path="$.scope.network", message=f"Unsupported scope.network '{scenario.scope.network}'"))
    if scenario.scope.target_source_mutation and scenario.scope.authority_level != InteractionAuthorityLevel.EXPLICIT_USER_AUTHORIZED_MUTATION:
        issues.append(ScenarioValidationIssue(code="target_source_mutation_requires_explicit_authority", path="$.scope", message="target_source_mutation=true requires EXPLICIT_USER_AUTHORIZED_MUTATION"))

    all_steps = list(scenario.setup_steps) + list(scenario.steps)
    if not all_steps:
        issues.append(ScenarioValidationIssue(code="empty_steps", path="$.steps", message="Scenario must define at least one step"))
    seen_step_ids = set()
    step_action_by_id: Dict[str, str] = {}
    step_order_by_id: Dict[str, int] = {}
    setup_count = len(scenario.setup_steps)
    for idx, step in enumerate(all_steps):
        step_path = f"$.setup_steps[{idx}]" if idx < setup_count else f"$.steps[{idx - setup_count}]"
        if not isinstance(step.id, str) or not step.id.strip():
            issues.append(ScenarioValidationIssue(code="empty_step_id", path=f"{step_path}.id", message="Step id must be a non-empty string"))
        elif step.id in seen_step_ids:
            issues.append(ScenarioValidationIssue(code="duplicate_step_id", path=f"{step_path}.id", message=f"Duplicate step id '{step.id}'"))
        else:
            seen_step_ids.add(step.id)
            step_action_by_id[step.id] = step.action
            step_order_by_id[step.id] = idx
        if step.action not in SUPPORTED_ACTIONS:
            issues.append(ScenarioValidationIssue(code="unknown_action", path=f"{step_path}.action", message=f"Unknown action '{step.action}'"))
        else:
            # Provider capability compatibility
            prov = scenario.execution.provider
            if prov == "cli" and (step.action in DESKTOP_ONLY_ACTIONS or step.action in HTTP_ONLY_ACTIONS):
                issues.append(ScenarioValidationIssue(
                    code="provider_action_incompatible",
                    path=f"{step_path}.action",
                    message=f"Action '{step.action}' is incompatible with interaction provider '{prov}'",
                ))
            elif prov == "http" and step.action in DESKTOP_ONLY_ACTIONS:
                issues.append(ScenarioValidationIssue(
                    code="provider_action_incompatible",
                    path=f"{step_path}.action",
                    message=f"Action '{step.action}' is incompatible with interaction provider '{prov}'",
                ))
            elif prov == "desktop" and step.action in HTTP_ONLY_ACTIONS and scenario.target.kind == "desktop_application":
                issues.append(ScenarioValidationIssue(
                    code="provider_action_incompatible",
                    path=f"{step_path}.action",
                    message=f"Action '{step.action}' is incompatible with desktop_application provider 'desktop' (use target.kind='hybrid_application' or provider='http')",
                ))
        if step.timeout_seconds is not None and not (0.1 <= step.timeout_seconds <= MAX_STEP_TIMEOUT_SECONDS):
            issues.append(ScenarioValidationIssue(code="invalid_step_timeout", path=f"$.steps[{idx}].timeout_seconds", message=f"Step timeout_seconds out of range"))
        if step.action in {"activate_control", "enter_text", "select_option", "read_control_state"}:
            if step.selector is None or step.selector.is_empty():
                issues.append(ScenarioValidationIssue(code="missing_or_empty_selector", path=f"$.steps[{idx}].selector", message=f"Action '{step.action}' requires a non-empty selector"))
        if step.selector is not None and step.selector.index is not None and step.selector.index < 0:
            issues.append(ScenarioValidationIssue(code="invalid_selector_index", path=f"$.steps[{idx}].selector.index", message="Selector index must be >= 0"))
        if step.action == "write_disposable_file":
            rel = str(step.params.get("relative_path", ""))
            if not rel or ".." in Path(rel).parts or Path(rel).is_absolute():
                issues.append(ScenarioValidationIssue(code="path_traversal_rejected", path=f"$.steps[{idx}].params.relative_path", message="write_disposable_file requires a safe relative_path"))
        if step.action == "run_command":
            cmd = step.command or step.params.get("command")
            if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and c for c in cmd):
                issues.append(ScenarioValidationIssue(code="missing_command", path=f"$.steps[{idx}].command", message="run_command requires a non-empty list of command strings"))
        if step.action == "sleep" and "seconds" in step.params:
            sec = step.params.get("seconds")
            if not isinstance(sec, (int, float)) or sec < 0 or sec > MAX_STEP_TIMEOUT_SECONDS:
                issues.append(ScenarioValidationIssue(code="invalid_sleep_seconds", path=f"$.steps[{idx}].params.seconds", message="sleep seconds must be >= 0 and <= MAX_STEP_TIMEOUT_SECONDS"))
        if step.action == "type_text" and step.value is None:
            issues.append(ScenarioValidationIssue(code="missing_value", path=f"$.steps[{idx}].value", message="type_text requires a string value"))
        if step.action == "send_keys":
            keys_val = step.value if step.value is not None else step.params.get("keys")
            if not isinstance(keys_val, str) or not keys_val.strip():
                issues.append(ScenarioValidationIssue(code="missing_keys", path=f"$.steps[{idx}].value", message="send_keys requires value or params.keys"))
            else:
                low_k = keys_val.lower().replace(" ", "")
                if any(bad in low_k for bad in ("ctrl+alt+del", "ctrl+shift+esc", "win+", "lwin", "rwin")):
                    issues.append(ScenarioValidationIssue(code="forbidden_key_chord", path=f"$.steps[{idx}].value", message=f"OS-reserved key chord rejected: {keys_val!r}"))
                elif any(ch in keys_val for ch in ("{", "}", "^", "%", "~", "(", ")")):
                    issues.append(ScenarioValidationIssue(
                        code="invalid_send_keys_syntax",
                        path=f"$.steps[{idx}].value",
                        message=f"Raw or ambiguous SendKeys syntax rejected: {keys_val!r}. Use canonical Mod+Key syntax (e.g. 'Ctrl+A', 'Enter').",
                    ))
        if step.continue_on_error and step.action in {"send_keys", "type_text", "enter_text", "click", "activate_control"}:
            issues.append(ScenarioValidationIssue(
                code="continue_on_error_on_input_step",
                path=f"$.steps[{idx}].continue_on_error",
                severity="warning",
                message=f"Step '{step.id}' ({step.action}) sets continue_on_error=true on an interactive input step; subsequent assertions may evaluate stale state.",
            ))
        if step.action == "click":
            has_sel = step.selector is not None and not step.selector.is_empty()
            has_coords = ("rel_x" in step.params and "rel_y" in step.params) or ("x" in step.params and "y" in step.params)
            if not has_sel and not has_coords:
                issues.append(ScenarioValidationIssue(code="missing_click_target", path=f"$.steps[{idx}]", message="click requires a non-empty selector or params.rel_x/rel_y"))
        if step.action == "resize_window":
            w = step.params.get("width")
            h = step.params.get("height")
            if not isinstance(w, int) or not isinstance(h, int) or w < 100 or h < 100:
                issues.append(ScenarioValidationIssue(code="invalid_window_size", path=f"$.steps[{idx}].params", message="resize_window requires integer width >= 100 and height >= 100"))
        if step.action in {"click", "right_click", "double_click", "mouse_down", "mouse_up", "drag", "hover", "move_pointer", "scroll"}:
            if "button" in step.params and str(step.params.get("button")).lower() not in {"left", "right", "middle"}:
                issues.append(ScenarioValidationIssue(code="invalid_pointer_button", path=f"$.steps[{idx}].params.button", message=f"Unsupported pointer button: {step.params.get('button')!r}"))
            if "coordinate_space" in step.params and str(step.params.get("coordinate_space")) not in {"window_relative", "client_relative", "physical_screen", "logical_display", "normalized_target"}:
                issues.append(ScenarioValidationIssue(code="invalid_coordinate_space", path=f"$.steps[{idx}].params.coordinate_space", message=f"Unsupported coordinate_space: {step.params.get('coordinate_space')!r}"))
            for tkey in ("step_delay_ms", "dwell_ms", "click_delay_ms"):
                if tkey in step.params:
                    try:
                        if float(step.params[tkey]) < 0:
                            issues.append(ScenarioValidationIssue(code="invalid_pointer_timing", path=f"$.steps[{idx}].params.{tkey}", message=f"{tkey} must be >= 0"))
                    except (TypeError, ValueError):
                        issues.append(ScenarioValidationIssue(code="invalid_pointer_timing", path=f"$.steps[{idx}].params.{tkey}", message=f"{tkey} must be numeric"))
            if step.action == "drag" and ("end_x" not in step.params or "end_y" not in step.params):
                issues.append(ScenarioValidationIssue(code="invalid_drag_config", path=f"$.steps[{idx}].params", message="drag requires end_x and end_y"))
        if step.action == "scroll" and "direction" in step.params:
            if str(step.params.get("direction")).lower() not in {"up", "down", "left", "right"}:
                issues.append(ScenarioValidationIssue(code="invalid_scroll_direction", path=f"$.steps[{idx}].params.direction", message="scroll direction must be up, down, left, or right"))
        if step.action == "http_request":
            if not (step.params.get("url") or scenario.target.base_url):
                issues.append(ScenarioValidationIssue(code="missing_url", path=f"$.steps[{idx}].params.url", message="http_request requires params.url or target.base_url"))
            method = str(step.params.get("method", "GET")).upper()
            if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
                issues.append(ScenarioValidationIssue(code="invalid_http_method", path=f"$.steps[{idx}].params.method", message=f"Unsupported HTTP method '{method}'"))

    if scenario.execution.session_mode not in SUPPORTED_SESSION_MODES:
        issues.append(ScenarioValidationIssue(code="invalid_session_mode", path="$.execution.session_mode", message=f"Unsupported session_mode '{scenario.execution.session_mode}'"))
    if scenario.evidence.recording_level not in SUPPORTED_RECORDING_LEVELS:
        issues.append(ScenarioValidationIssue(code="invalid_recording_level", path="$.evidence.recording_level", message=f"Unsupported recording_level '{scenario.evidence.recording_level}'"))
    if scenario.target.executable_sha256 is not None and scenario.target.executable_sha256 != "":
        if not is_valid_sha256(scenario.target.executable_sha256):
            issues.append(ScenarioValidationIssue(code="invalid_executable_sha256", path="$.target.executable_sha256", message="target.executable_sha256 must be a valid 64-character hexadecimal SHA-256 digest"))
    if scenario.execution.session_mode == "qualification":
        if scenario.target.executable and not (scenario.target.executable_sha256 and is_valid_sha256(scenario.target.executable_sha256)):
            issues.append(ScenarioValidationIssue(code="missing_pinned_executable_sha256", path="$.target.executable_sha256", message="Qualification scenarios targeting an executable must pin a valid 64-character hexadecimal target.executable_sha256; use execution.session_mode='observation_only' for unpinned recordings."))
        if not scenario.assertions:
            issues.append(ScenarioValidationIssue(code="no_assertions_defined", path="$.assertions", message="Qualification scenarios must define at least one meaningful independent assertion; use execution.session_mode='observation_only' for non-qualifying recordings."))
        elif not any(a.meaningful for a in scenario.assertions):
            issues.append(ScenarioValidationIssue(code="no_meaningful_assertions", path="$.assertions", message="Qualification scenarios must define at least one assertion with meaningful=true."))

    seen_assertion_ids = set()
    for idx, assertion in enumerate(scenario.assertions):
        apath = f"$.assertions[{idx}]"
        if not isinstance(assertion.id, str) or not assertion.id.strip():
            issues.append(ScenarioValidationIssue(code="empty_assertion_id", path=f"{apath}.id", message="Assertion id must be a non-empty string"))
        elif assertion.id in seen_assertion_ids:
            issues.append(ScenarioValidationIssue(code="duplicate_assertion_id", path=f"{apath}.id", message=f"Duplicate assertion id '{assertion.id}'"))
        seen_assertion_ids.add(assertion.id)

        atype = assertion.type
        if atype not in SUPPORTED_ASSERTIONS:
            issues.append(ScenarioValidationIssue(code="unknown_assertion", path=f"{apath}.type", message=f"Unknown assertion type '{atype}'"))
            continue

        params = assertion.params or {}
        ref_step_id = assertion.target or params.get("step_id")
        if ref_step_id is not None and not isinstance(ref_step_id, str):
            ref_step_id = str(ref_step_id)

        # 1. Required single-step references & action-type compatibility
        if atype in ASSERTION_REQUIRED_STEP_ACTIONS:
            allowed_actions = ASSERTION_REQUIRED_STEP_ACTIONS[atype]
            if not ref_step_id or not ref_step_id.strip():
                issues.append(ScenarioValidationIssue(
                    code="missing_step_reference",
                    path=f"{apath}.target",
                    message=f"Assertion '{atype}' requires target or params.step_id referencing a step with action in {sorted(allowed_actions)}",
                ))
            elif ref_step_id not in step_action_by_id:
                issues.append(ScenarioValidationIssue(
                    code="unknown_step_reference",
                    path=f"{apath}.target",
                    message=f"Assertion '{atype}' references unknown step_id '{ref_step_id}'",
                ))
            else:
                actual_action = step_action_by_id[ref_step_id]
                if actual_action not in allowed_actions:
                    issues.append(ScenarioValidationIssue(
                        code="incompatible_step_action_type",
                        path=f"{apath}.target",
                        message=f"Assertion '{atype}' references step '{ref_step_id}' with action '{actual_action}', expected one of {sorted(allowed_actions)}",
                    ))

        # 2. Required pair-step references (visual_changed / visual_unchanged) + ordering
        if atype in ASSERTION_PAIR_STEP_ACTIONS:
            allowed_actions = ASSERTION_PAIR_STEP_ACTIONS[atype]
            before_id = params.get("before_step")
            after_id = params.get("after_step") or assertion.target
            for label, sid in (("before_step", before_id), ("after_step", after_id)):
                if not isinstance(sid, str) or not sid.strip():
                    issues.append(ScenarioValidationIssue(
                        code="missing_step_reference",
                        path=f"{apath}.params.{label}",
                        message=f"Assertion '{atype}' requires '{label}' referencing a screenshot-producing step",
                    ))
                elif sid not in step_action_by_id:
                    issues.append(ScenarioValidationIssue(
                        code="unknown_step_reference",
                        path=f"{apath}.params.{label}",
                        message=f"Assertion '{atype}' {label} references unknown step_id '{sid}'",
                    ))
                elif step_action_by_id[sid] not in allowed_actions:
                    issues.append(ScenarioValidationIssue(
                        code="incompatible_step_action_type",
                        path=f"{apath}.params.{label}",
                        message=f"Assertion '{atype}' {label} references step '{sid}' with action '{step_action_by_id[sid]}', expected one of {sorted(allowed_actions)}",
                    ))
            if (
                isinstance(before_id, str) and isinstance(after_id, str)
                and before_id in step_order_by_id and after_id in step_order_by_id
                and step_order_by_id[before_id] >= step_order_by_id[after_id]
            ):
                issues.append(ScenarioValidationIssue(
                    code="invalid_step_reference_order",
                    path=f"{apath}.params",
                    message=f"Assertion '{atype}' requires before_step '{before_id}' (index {step_order_by_id[before_id]}) to precede after_step '{after_id}' (index {step_order_by_id[after_id]})",
                ))

        # 3. Optional step references: if provided, must exist and match compatible action
        if atype in ASSERTION_OPTIONAL_STEP_ACTIONS:
            allowed_actions = ASSERTION_OPTIONAL_STEP_ACTIONS[atype]
            if ref_step_id and ref_step_id.strip():
                if ref_step_id not in step_action_by_id:
                    issues.append(ScenarioValidationIssue(
                        code="unknown_step_reference",
                        path=f"{apath}.target",
                        message=f"Assertion '{atype}' references unknown step_id '{ref_step_id}'",
                    ))
                else:
                    actual_action = step_action_by_id[ref_step_id]
                    if actual_action not in allowed_actions:
                        issues.append(ScenarioValidationIssue(
                            code="incompatible_step_action_type",
                            path=f"{apath}.target",
                            message=f"Assertion '{atype}' references step '{ref_step_id}' with action '{actual_action}', expected one of {sorted(allowed_actions)}",
                        ))

        # 4. Explicit params.step_id on JSON assertions must exist
        if atype in {"json_field_equals", "json_schema_matches"}:
            explicit_sid = params.get("step_id")
            if explicit_sid is not None and (not isinstance(explicit_sid, str) or explicit_sid not in step_action_by_id):
                issues.append(ScenarioValidationIssue(
                    code="unknown_step_reference",
                    path=f"{apath}.params.step_id",
                    message=f"Assertion '{atype}' references unknown step_id '{explicit_sid}'",
                ))

        # 5. Required assertion parameters & expected-value types
        if atype == "exit_code_equals" and (isinstance(assertion.expected, bool) or not isinstance(assertion.expected, int)):
            issues.append(ScenarioValidationIssue(code="invalid_expected_type", path=f"{apath}.expected", message="exit_code_equals requires an integer expected value"))
        if atype == "http_status_equals" and (isinstance(assertion.expected, bool) or not isinstance(assertion.expected, int)):
            issues.append(ScenarioValidationIssue(code="invalid_expected_type", path=f"{apath}.expected", message="http_status_equals requires an integer expected status code"))
        if atype == "json_field_equals" and not (params.get("field") or params.get("json_path")):
            issues.append(ScenarioValidationIssue(code="missing_field_param", path=f"{apath}.params.field", message="json_field_equals requires params.field"))
        if atype == "template_matches" and not (isinstance(params.get("template_path"), str) and params.get("template_path", "").strip()):
            issues.append(ScenarioValidationIssue(code="missing_required_param", path=f"{apath}.params.template_path", message="template_matches requires non-empty params.template_path"))
        if atype in FILE_PATH_ASSERTIONS:
            fp = assertion.target or params.get("path")
            if not isinstance(fp, str) or not fp.strip():
                issues.append(ScenarioValidationIssue(code="missing_required_param", path=f"{apath}.target", message=f"{atype} requires target or params.path"))
        if atype == "file_hash_equals" and (not isinstance(assertion.expected, str) or not assertion.expected.strip()):
            issues.append(ScenarioValidationIssue(code="missing_expected_value", path=f"{apath}.expected", message="file_hash_equals requires a non-empty expected hash string"))
        if atype == "control_exists":
            has_ref = bool(ref_step_id and ref_step_id.strip())
            has_sel = assertion.selector is not None and not assertion.selector.is_empty()
            if not has_ref and not has_sel:
                issues.append(ScenarioValidationIssue(code="missing_required_param", path=f"{apath}", message="control_exists requires a step reference (target/params.step_id) or a non-empty selector"))
        if atype == "database_record_exists":
            q = str(params.get("query", "")).strip().lower()
            if not q.startswith("select "):
                issues.append(ScenarioValidationIssue(code="invalid_sql_query", path=f"{apath}.params.query", message="database_record_exists requires a SELECT query"))

    valid = not any(getattr(i, "severity", "error") == "error" for i in issues)
    return (scenario if valid else None, ScenarioValidationResult(valid=valid, scenario_id=scenario.id, scenario_hash=scenario.compute_hash() if valid else None, issues=issues))


def get_dogfood_scenario_json_schema() -> Dict[str, Any]:
    schema = DogfoodScenario.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "UTAVO Dogfood Scenario Schema v1"
    schema["x-utavo-schema-version"] = DOGFOOD_SCHEMA_VERSION
    schema["x-supported-actions"] = sorted(SUPPORTED_ACTIONS)
    schema["x-supported-assertions"] = sorted(SUPPORTED_ASSERTIONS)
    return schema
