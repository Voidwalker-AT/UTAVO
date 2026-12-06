"""Execution policy and bounded process execution result models (Milestone 7)."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field, field_validator


class ExecutionPolicy(BaseModel):
    """Explicit resource and scope bounds for UTAVO-managed subprocess execution."""

    timeout_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)
    max_stdout_bytes: int = Field(default=262_144, ge=256, le=64 * 1024 * 1024)
    max_stderr_bytes: int = Field(default=262_144, ge=256, le=64 * 1024 * 1024)
    allow_network_loopback_only: bool = True
    allowed_working_dir: Optional[str] = None
    enforce_process_tree_cleanup: bool = True

    @field_validator("timeout_seconds")
    @classmethod
    def _check_timeout(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("timeout_seconds must be positive")
        return v


class BoundedProcessResult(BaseModel):
    """Structured result from a bounded subprocess execution with explicit truncation & cleanup flags."""

    exit_code: Optional[int] = None
    timed_out: bool = False
    stdout: str = ""
    stderr: str = ""
    stdout_bytes_captured: int = 0
    stderr_bytes_captured: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    duration_ms: float = 0.0
    process_tree_cleanup_mechanism: str = "direct_terminate"
    process_tree_terminated: bool = False
    isolation_boundary_note: str = (
        "Enforces working-directory scope, bounded streaming output capture, timeout, "
        "and owned process-tree termination; does not provide OS container or VM sandboxing."
    )
