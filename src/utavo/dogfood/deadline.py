"""UTAVO v1.5.0 Phase 2 — Monotonic deadline budgeting and launch diagnostics."""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional

from pydantic import BaseModel, Field


class LaunchPhaseRecord(BaseModel):
    phase: str
    started_offset_ms: float = 0.0
    duration_ms: float = 0.0
    status: str = "ok"  # ok | timeout | error | skipped
    detail: str = ""
    budget_remaining_ms: float = 0.0


class LaunchDiagnostics(BaseModel):
    budget_total_ms: float = 0.0
    elapsed_ms: float = 0.0
    remaining_ms: float = 0.0
    budget_exceeded: bool = False
    timed_out_phase: Optional[str] = None
    launcher_pid: Optional[int] = None
    window_owner_pid: Optional[int] = None
    discovered_hwnds: List[int] = Field(default_factory=list)
    phases: List[LaunchPhaseRecord] = Field(default_factory=list)


class DeadlineBudget:
    """Strictly monotonic deadline budget that bounds parent, child, and nested probe timeouts."""

    def __init__(
        self,
        total_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        parent: Optional["DeadlineBudget"] = None,
        label: str = "scenario",
    ) -> None:
        if total_seconds <= 0:
            raise ValueError("total_seconds must be > 0")
        self._clock = clock
        self.label = label
        self.started_monotonic = clock()
        own_deadline = self.started_monotonic + float(total_seconds)
        if parent is not None:
            self.deadline_monotonic = min(own_deadline, parent.deadline_monotonic)
            self.total_seconds = max(0.0, self.deadline_monotonic - self.started_monotonic)
        else:
            self.deadline_monotonic = own_deadline
            self.total_seconds = float(total_seconds)
        self.phases: List[LaunchPhaseRecord] = []
        self.timed_out_phase: Optional[str] = None

    def remaining(self) -> float:
        return max(0.0, self.deadline_monotonic - self._clock())

    def remaining_ms(self) -> float:
        return round(self.remaining() * 1000.0, 3)

    def elapsed(self) -> float:
        return max(0.0, self._clock() - self.started_monotonic)

    def elapsed_ms(self) -> float:
        return round(self.elapsed() * 1000.0, 3)

    def is_expired(self) -> bool:
        return self._clock() >= self.deadline_monotonic

    def clamp_timeout(self, requested_seconds: float, *, min_seconds: float = 0.0) -> float:
        """Clamp a requested step or nested probe timeout to the remaining parent budget."""
        rem = self.remaining()
        if rem <= 0.0:
            return 0.0
        req = max(float(min_seconds), float(requested_seconds))
        return min(req, rem)

    def child_budget(self, cap_seconds: float, *, label: str = "child") -> "DeadlineBudget":
        """Create a child budget that can never outlive this parent budget."""
        eff = max(1e-6, min(float(cap_seconds), max(1e-6, self.remaining())))
        child = DeadlineBudget(eff, clock=self._clock, parent=self, label=label)
        if self.is_expired():
            child.deadline_monotonic = self.deadline_monotonic
        return child

    @contextmanager
    def phase_span(self, phase_name: str, *, detail: str = "") -> Iterator[LaunchPhaseRecord]:
        start_offset = self.elapsed_ms()
        t0 = self._clock()
        rec = LaunchPhaseRecord(
            phase=phase_name,
            started_offset_ms=start_offset,
            status="ok",
            detail=detail,
        )
        try:
            yield rec
        except TimeoutError as exc:
            rec.status = "timeout"
            rec.detail = str(exc) or rec.detail
            if self.timed_out_phase is None:
                self.timed_out_phase = phase_name
            raise
        except Exception as exc:
            rec.status = "error"
            rec.detail = str(exc) or rec.detail
            raise
        finally:
            rec.duration_ms = round(max(0.0, self._clock() - t0) * 1000.0, 3)
            rec.budget_remaining_ms = self.remaining_ms()
            if self.is_expired() and rec.status == "ok":
                rec.status = "timeout"
                if self.timed_out_phase is None:
                    self.timed_out_phase = phase_name
            self.phases.append(rec)

    def to_launch_diagnostics(
        self,
        *,
        launcher_pid: Optional[int] = None,
        window_owner_pid: Optional[int] = None,
        discovered_hwnds: Optional[List[int]] = None,
    ) -> LaunchDiagnostics:
        return LaunchDiagnostics(
            budget_total_ms=round(self.total_seconds * 1000.0, 3),
            elapsed_ms=self.elapsed_ms(),
            remaining_ms=self.remaining_ms(),
            budget_exceeded=self.is_expired() or (self.timed_out_phase is not None),
            timed_out_phase=self.timed_out_phase,
            launcher_pid=launcher_pid,
            window_owner_pid=window_owner_pid,
            discovered_hwnds=list(discovered_hwnds or []),
            phases=list(self.phases),
        )
