"""Fixed safe ULVO CLI qualification adapter (observation collector + ULVO isolation).

Key invariants:
- Zero shell execution (`shell=False` always); strict safe token validation.
- Explicit approval required and bound to deterministic `plan.plan_id`.
- Production-side ULVO environment scrubbing (`VIRTUAL_ENV`, `PYTHONPATH`,
  `PYTHONHOME`, and outer `ULVO\\vault\\environments` PATH entries stripped)
  so nested ULVO execution never selects an outer ULVO venv as target Python.
- Bounded console-script resolution: console scripts must resolve strictly
  inside the target project's resolved ULVO environment directory.
- Bounded per-invocation execution timeout with child process termination.
- Separates observation collection from central acceptance evaluation
  (`qualification_evaluator.evaluate_observation`).
"""

import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    RequirementResult,
)
from ..models.testing import RuntimeIdentity
from .qualification_evaluator import aggregate_qualification_verdict, evaluate_observation
from .ulvo_pytest_adapter import parse_ulvo_mixed_stdout
from .ulvo_runner import run_ulvo_command as _shared_run_ulvo_command

_SAFE_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_SAFE_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_FORBIDDEN_CHARS = set(";|&><`$\n\r\x00")
_DEFAULT_TIMEOUT_SECONDS = 30.0


def validate_entrypoint(entrypoint: Any) -> Tuple[Optional[List[str]], Optional[str]]:
    """Validate declared CLI entrypoint and return fixed argv prefix or error."""
    if not isinstance(entrypoint, str) or not entrypoint.strip():
        return None, "Missing or empty 'entrypoint' in product CLI contract."
    raw = entrypoint.strip()
    if any(ch in _FORBIDDEN_CHARS for ch in raw) or ".." in raw:
        return None, f"Unsafe characters in entrypoint: {raw!r}"
    if raw.startswith("python -m "):
        mod = raw[len("python -m "):].strip()
        if not _SAFE_MODULE_RE.match(mod):
            return None, f"Invalid Python module name in entrypoint: {mod!r}"
        return ["python", "-m", mod], None
    if _SAFE_SCRIPT_RE.match(raw):
        return [raw], None
    return None, f"Unsupported entrypoint format '{raw}'; use console script name or 'python -m <module>'."


def validate_arg_vector(args: Any, field_name: str) -> Tuple[Optional[List[str]], Optional[str]]:
    """Validate a declared CLI argument vector (fixed list of safe tokens)."""
    if not isinstance(args, list) or not args:
        return None, f"Missing or empty '{field_name}' list in product CLI contract."
    cleaned: List[str] = []
    for item in args:
        if not isinstance(item, str) or not item or len(item) > 128:
            return None, f"Invalid argument token in '{field_name}': {item!r}"
        if any(ch in _FORBIDDEN_CHARS for ch in item) or ".." in item:
            return None, f"Unsafe characters in '{field_name}' argument: {item!r}"
        cleaned.append(item)
    return cleaned, None


def _normalize_win_path(raw: Optional[str]) -> Optional[Path]:
    if not raw:
        return None
    cleaned = raw[4:] if raw.startswith("\\\\?\\") else raw
    try:
        return Path(cleaned).resolve()
    except OSError:
        return Path(cleaned)


def build_sanitized_ulvo_env(ulvo_bin: Optional[str] = None) -> Dict[str, str]:
    """Build a sanitized environment for invoking ULVO so outer venvs never leak into target resolution."""
    env = os.environ.copy()
    for var in ("VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "CONDA_PREFIX"):
        env.pop(var, None)

    ulvo_dir = str(Path(ulvo_bin).parent).lower() if ulvo_bin else ""
    raw_path = env.get("PATH", "")
    kept: List[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        low = entry.replace("/", "\\").lower()
        if "\\ulvo\\vault\\environments\\" in low:
            continue
        if "\\clean_venv\\" in low or "\\snapshot_venv\\" in low or "\\.venv\\" in low:
            continue
        kept.append(entry)

    if ulvo_bin and ulvo_dir and not any(e.lower() == ulvo_dir for e in kept):
        kept.insert(0, str(Path(ulvo_bin).parent))

    env["PATH"] = os.pathsep.join(kept)
    return env


def capture_source_identity(project_root: Path) -> Dict[str, Any]:
    """Delegate to canonical source identity capture in ulvo_runner (including non-Git content manifests)."""
    from .ulvo_runner import capture_source_identity as _canonical_capture

    return _canonical_capture(project_root)


class UlvoCliQualificationAdapter:
    """Fixed, safe adapter that collects observations via ULVO and delegates evaluation centrally."""

    adapter_name = "ulvo_cli"

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        execution_mode: str = "ulvo",
        python_executable: Optional[str] = None,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin or shutil.which("ulvo")
        self.timeout_seconds = timeout_seconds
        self.execution_mode = execution_mode
        self.python_executable = python_executable
        self._ulvo_env = build_sanitized_ulvo_env(self.ulvo_bin)
        self._active_provider: Optional[Any] = None
        self._active_selection: Optional[Any] = None

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
        run_id: Optional[UUID] = None,
    ) -> QualificationRun:
        run_uuid = run_id or uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        resolved_root = project_root.resolve()
        evidence_dir = self.evidence_root / "qualification" / str(run_uuid)
        evidence_dir.mkdir(parents=True, exist_ok=True)

        provenance = QualificationProvenance(
            project_name=project_name,
            project_root=str(resolved_root),
            source_identity=capture_source_identity(resolved_root),
            classification={
                "domains": list(classification.domains),
                "categories": list(classification.categories),
                "capabilities": list(classification.capabilities),
                "profile_ids": list(classification.profile_ids),
                "contract": dict(classification.contract or {}),
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            plan_id=plan.plan_id,
            adapter_name=self.adapter_name,
            resolved_requirements=[
                r.model_dump(mode="json") for r in plan.applicable_requirements
            ],
        )

        def _finish(
            observations: List[QualificationObservation],
            runtime_id: RuntimeIdentity,
            ulvo_meta: Dict[str, Any],
            notes: Optional[str] = None,
        ) -> QualificationRun:
            results: List[RequirementResult] = [evaluate_observation(o) for o in observations]
            verdict = aggregate_qualification_verdict(results, plan.conflicts)
            finished_at = datetime.now()
            qrun = QualificationRun(
                id=run_uuid,
                run_kind="qualification",
                project_id=classification.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=plan.resolved_profile_ids,
                verdict=verdict,
                approved=approved,
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                runtime_identity=runtime_id,
                provenance=provenance,
                observations=observations,
                results=results,
                conflicts=plan.conflicts,
                evidence_dir=str(evidence_dir),
                ulvo_meta=ulvo_meta,
                notes=notes,
            )
            (evidence_dir / "qualification_receipt.json").write_text(
                qrun.model_dump_json(indent=2), encoding="utf-8"
            )
            return qrun

        base_runtime = RuntimeIdentity(runner_name="ulvo_cli", working_dir=str(resolved_root))

        if not approved:
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, not_executed_reason="Qualification plan not approved for execution.",
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"approved": False}, notes="Qualification execution blocked: plan not approved.")

        if not expected_plan_id:
            reason = (
                "Approval requires an explicit --plan-id matching the inspected qualification plan "
                f"(current plan_id={plan.plan_id})."
            )
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"missing_plan_id": True, "actual_plan_id": plan.plan_id}, notes=reason)

        if expected_plan_id != plan.plan_id:
            reason = (
                f"Approval plan mismatch: approved plan_id={expected_plan_id} "
                f"does not match current resolved plan_id={plan.plan_id}. Re-inspect plan before approving."
            )
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"plan_id_mismatch": True, "expected_plan_id": expected_plan_id, "actual_plan_id": plan.plan_id}, notes=reason)

        if plan.conflicts:
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, blocked_reason="Blocked by conflicting qualification requirements.",
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"conflicts": plan.conflicts}, notes="; ".join(plan.conflicts))

        if plan.contract_issues:
            reason = "; ".join(plan.contract_issues)
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"contract_issues": plan.contract_issues}, notes=reason)

        from .providers import (
            NativeExecutionProvider,
            ProviderUnavailableError,
            select_execution_provider,
        )

        try:
            provider, selection = select_execution_provider(
                mode=self.execution_mode,
                project_root=resolved_root,
                ulvo_bin=self.ulvo_bin,
                python_executable=self.python_executable,
                require_ulvo_manifest=True,
            )
        except ProviderUnavailableError as exc:
            reason = str(exc)
            obs = [
                QualificationObservation(
                    requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                    level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                    check_kind=r.check_kind, blocked_reason=reason,
                )
                for r in plan.applicable_requirements
            ]
            return _finish(obs, base_runtime, {"provider_unavailable": True, "reason": reason}, notes=reason)

        self._active_provider = provider
        self._active_selection = selection
        is_native = isinstance(provider, NativeExecutionProvider)

        if not is_native:
            if not self.ulvo_bin:
                reason = "ULVO binary not found on PATH; cannot execute qualification without ULVO."
                obs = [
                    QualificationObservation(
                        requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                        level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                        check_kind=r.check_kind, blocked_reason=reason,
                    )
                    for r in plan.applicable_requirements
                ]
                return _finish(obs, base_runtime, {"ulvo_missing": True}, notes=reason)

            manifest_path = resolved_root / ".ulvo" / "manifest.toml"
            if not manifest_path.is_file():
                reason = (
                    f"Missing ULVO manifest at {manifest_path}; refusing to run without "
                    "an approved ULVO environment."
                )
                obs = [
                    QualificationObservation(
                        requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                        level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                        check_kind=r.check_kind, blocked_reason=reason,
                    )
                    for r in plan.applicable_requirements
                ]
                return _finish(obs, base_runtime, {"manifest_missing": True}, notes=reason)

            runtime_id, probe_meta, probe_error, ulvo_env_dir, probe_paths = self._resolve_ulvo_runtime(
                resolved_root, evidence_dir
            )
        else:
            runtime_id, probe_meta, probe_error, ulvo_env_dir, probe_paths = self._resolve_native_runtime(
                resolved_root, evidence_dir, provider, selection
            )

        if probe_error is not None:
            obs: List[QualificationObservation] = []
            for r in plan.applicable_requirements:
                if r.check_kind == "ulvo.runtime_resolve":
                    obs.append(
                        QualificationObservation(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            launch_error=probe_error,
                            timed_out=bool(probe_meta.get("timed_out")),
                            stdout_path=probe_paths.get("stdout"),
                            stderr_path=probe_paths.get("stderr"),
                            ulvo_meta_path=probe_paths.get("meta"),
                        )
                    )
                else:
                    obs.append(
                        QualificationObservation(
                            requirement_id=r.requirement_id,
                            requirement_version=r.requirement_version,
                            level=r.level,
                            mandatory=r.mandatory,
                            adapter_type=r.adapter_type,
                            check_kind=r.check_kind,
                            blocked_reason=f"Blocked: ULVO runtime resolution failed ({probe_error}).",
                        )
                    )
            return _finish(obs, runtime_id, probe_meta, notes=probe_error)

        observations: List[QualificationObservation] = []
        entrypoint_ok: Optional[bool] = None
        contract = classification.contract or {}

        for req in plan.applicable_requirements:
            if req.adapter_type not in {self.adapter_name, "ulvo_runtime"}:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        unsupported_reason=(
                            f"Requirement requires adapter '{req.adapter_type}', "
                            f"which is not supported by '{self.adapter_name}'."
                        ),
                    )
                )
                continue

            if req.check_kind == "ulvo.runtime_resolve":
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        exit_code=0,
                        stdout_path=probe_paths.get("stdout"),
                        stderr_path=probe_paths.get("stderr"),
                        ulvo_meta_path=probe_paths.get("meta"),
                        extra={
                            "provider": "native" if is_native else "ulvo",
                            "environment_ownership": runtime_id.environment_ownership,
                        },
                    )
                )
                continue

            if req.check_kind == "software.root_exists":
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        exit_code=0 if resolved_root.is_dir() else 1,
                    )
                )
                continue

            ep_argv, ep_err = validate_entrypoint(contract.get("entrypoint"))
            if ep_err or ep_argv is None:
                if req.check_kind == "cli.entrypoint":
                    entrypoint_ok = False
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        blocked_reason=ep_err or "Invalid entrypoint.",
                    )
                )
                continue

            if req.check_kind == "cli.entrypoint":
                obs_ep = self._collect_entrypoint_observation(
                    resolved_root=resolved_root,
                    ulvo_env_dir=ulvo_env_dir,
                    evidence_dir=evidence_dir,
                    req=req,
                    ep_argv=ep_argv,
                )
                entrypoint_ok = (
                    obs_ep.exit_code == 0
                    and not obs_ep.timed_out
                    and not obs_ep.launch_error
                    and bool(obs_ep.extra.get("resolved_entrypoint"))
                    and (True if is_native else bool(obs_ep.extra.get("within_ulvo_env", False)))
                )
                observations.append(obs_ep)
                continue

            # Prerequisite gate: never run downstream CLI checks if entrypoint failed
            if entrypoint_ok is False:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        blocked_reason=(
                            "Blocked: prerequisite cli.entrypoint_available failed; "
                            "skipping downstream CLI invocation to prevent false positives."
                        ),
                    )
                )
                continue

            arg_field_map = {
                "cli.benign_invocation": "benign_args",
                "cli.help_output": "help_args",
                "cli.invalid_invocation": "invalid_args",
                "cli.json_output": "json_args",
            }
            field_name = arg_field_map.get(req.check_kind)
            if field_name is None:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        unsupported_reason=f"Unsupported check_kind '{req.check_kind}'.",
                    )
                )
                continue

            args_vec, args_err = validate_arg_vector(contract.get(field_name), field_name)
            if args_err or args_vec is None:
                observations.append(
                    QualificationObservation(
                        requirement_id=req.requirement_id,
                        requirement_version=req.requirement_version,
                        level=req.level,
                        mandatory=req.mandatory,
                        adapter_type=req.adapter_type,
                        check_kind=req.check_kind,
                        blocked_reason=args_err or f"Missing '{field_name}'.",
                    )
                )
                continue

            obs_cli = self._collect_cli_observation(
                resolved_root=resolved_root,
                evidence_dir=evidence_dir,
                req=req,
                target_argv=ep_argv + args_vec,
            )
            observations.append(obs_cli)

        return _finish(observations, runtime_id, probe_meta)

    def _run_ulvo_command(
        self,
        resolved_root: Path,
        target_argv: List[str],
        evidence_dir: Path,
        artifact_prefix: str,
    ) -> Dict[str, Any]:
        """Run a fixed command inside the active provider (ULVO or Native) with bounded timeout & tree cleanup."""
        from .providers import NativeExecutionProvider

        if isinstance(self._active_provider, NativeExecutionProvider):
            res = self._active_provider.execute(
                target_argv,
                cwd=resolved_root,
                project_root=resolved_root,
                timeout_seconds=self.timeout_seconds,
                evidence_dir=evidence_dir,
                explicit_authorization=True,
            )
            stdout_path = evidence_dir / f"{artifact_prefix}_stdout.log"
            stderr_path = evidence_dir / f"{artifact_prefix}_stderr.log"
            meta_path = evidence_dir / f"{artifact_prefix}_meta.json"
            stdout_path.write_text(res.stdout, encoding="utf-8")
            stderr_path.write_text(res.stderr, encoding="utf-8")
            meta = {
                "provider": "native",
                "command_argv": res.command,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "timed_out": res.timed_out,
                "native_receipt": res.native_receipt.model_dump(mode="json") if res.native_receipt else None,
            }
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            return {
                "command_argv": res.command,
                "exit_code": res.exit_code,
                "duration_ms": res.duration_ms,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "stdout_path": str(stdout_path),
                "stderr_path": str(stderr_path),
                "meta_path": str(meta_path),
                "timed_out": res.timed_out,
                "launch_error": res.error_message if res.exit_code is None else None,
                "ulvo_envelope": None,
                "native_receipt": res.native_receipt.model_dump(mode="json") if res.native_receipt else None,
            }

        return _shared_run_ulvo_command(
            ulvo_bin=str(self.ulvo_bin),
            ulvo_env=self._ulvo_env,
            resolved_root=resolved_root,
            target_argv=target_argv,
            evidence_dir=evidence_dir,
            artifact_prefix=artifact_prefix,
            timeout_seconds=self.timeout_seconds,
        )

    def _resolve_native_runtime(
        self,
        resolved_root: Path,
        evidence_dir: Path,
        provider: Any,
        selection: Any,
    ) -> Tuple[RuntimeIdentity, Dict[str, Any], Optional[str], Optional[Path], Dict[str, str]]:
        probe_code = (
            "import json,os,sys; "
            "print(json.dumps({'executable': sys.executable, 'version': sys.version.split()[0], "
            "'prefix': sys.prefix, 'cwd': os.getcwd()}))"
        )
        res = self._run_ulvo_command(
            resolved_root=resolved_root,
            target_argv=["python", "-c", probe_code],
            evidence_dir=evidence_dir,
            artifact_prefix="native_runtime_probe",
        )
        paths = {
            "stdout": res["stdout_path"],
            "stderr": res["stderr_path"],
            "meta": res["meta_path"],
        }
        if res["timed_out"] or res["launch_error"] or res["exit_code"] != 0:
            err = res["launch_error"] or f"Native runtime probe exited {res['exit_code']}: {(res['stderr'] or res['stdout']).strip()[:300]}"
            rt = RuntimeIdentity(provider="native", runner_name="native_cli", working_dir=str(resolved_root))
            return rt, {"provider": "native", "selection": selection.model_dump(mode="json")}, err, None, paths
        try:
            probe_data = json.loads(res["stdout"].strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            err = f"Native runtime probe did not return valid JSON metadata: {exc}"
            rt = RuntimeIdentity(provider="native", runner_name="native_cli", working_dir=str(resolved_root))
            return rt, {"provider": "native"}, err, None, paths
        env_dir = _normalize_win_path(probe_data.get("prefix"))
        _, ownership = provider.resolve_python_executable(resolved_root)
        rt = RuntimeIdentity(
            provider="native",
            environment_ownership=ownership,
            ulvo_version=None,
            runner_name="native_cli",
            environment_id=f"native:{ownership}",
            environment_path=str(env_dir) if env_dir else None,
            python_executable=probe_data.get("executable"),
            python_version=probe_data.get("version"),
            working_dir=probe_data.get("cwd") or str(resolved_root),
        )
        meta = {
            "provider": "native",
            "selection": selection.model_dump(mode="json"),
            "native_receipt": res.get("native_receipt"),
            "probe": probe_data,
        }
        return rt, meta, None, env_dir, paths

    def _resolve_ulvo_runtime(
        self, resolved_root: Path, evidence_dir: Path
    ) -> Tuple[RuntimeIdentity, Dict[str, Any], Optional[str], Optional[Path], Dict[str, str]]:
        probe_code = (
            "import json,os,sys; "
            "print(json.dumps({'executable': sys.executable, 'version': sys.version.split()[0], "
            "'prefix': sys.prefix, 'cwd': os.getcwd()}))"
        )
        res = self._run_ulvo_command(
            resolved_root=resolved_root,
            target_argv=["python", "-c", probe_code],
            evidence_dir=evidence_dir,
            artifact_prefix="ulvo_runtime_probe",
        )
        paths = {
            "stdout": res["stdout_path"],
            "stderr": res["stderr_path"],
            "meta": res["meta_path"],
        }
        envelope = res["ulvo_envelope"] or {}
        if res["timed_out"] or res["launch_error"]:
            rt = RuntimeIdentity(runner_name="ulvo_cli", working_dir=str(resolved_root))
            return rt, {"timed_out": res["timed_out"], "ulvo_envelope": envelope}, res["launch_error"], None, paths

        if res["exit_code"] != 0:
            err = f"ULVO runtime probe exited {res['exit_code']}: {(res['stderr'] or res['stdout']).strip()[:300]}"
            rt = RuntimeIdentity(runner_name="ulvo_cli", working_dir=str(resolved_root))
            return rt, {"ulvo_envelope": envelope, "probe_exit_code": res["exit_code"]}, err, None, paths

        try:
            probe_data = json.loads(res["stdout"].strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            err = f"ULVO runtime probe did not return valid JSON metadata: {exc}"
            rt = RuntimeIdentity(runner_name="ulvo_cli", working_dir=str(resolved_root))
            return rt, {"ulvo_envelope": envelope}, err, None, paths

        ulvo_env_dir = _normalize_win_path(probe_data.get("prefix"))
        native_rec = res.get("native_receipt") or {}
        fallback_dir_id = (
            ulvo_env_dir.parent.name
            if ulvo_env_dir is not None and ulvo_env_dir.name.lower() == "env"
            else (ulvo_env_dir.name if ulvo_env_dir else None)
        )
        env_id = (
            native_rec.get("instance_id")
            or envelope.get("instance_id")
            or envelope.get("environment_id")
            or fallback_dir_id
        )
        spec_hash = native_rec.get("portable_spec_hash") or envelope.get("portable_spec_hash")
        rt = RuntimeIdentity(
            runner_name="ulvo_cli",
            environment_id=env_id,
            python_executable=probe_data.get("executable"),
            python_version=probe_data.get("version"),
            specification_hash=spec_hash,
            working_dir=probe_data.get("cwd") or str(resolved_root),
        )
        return rt, {"ulvo_envelope": envelope, "native_receipt": native_rec or None, "probe": probe_data}, None, ulvo_env_dir, paths

    def _collect_entrypoint_observation(
        self,
        resolved_root: Path,
        ulvo_env_dir: Optional[Path],
        evidence_dir: Path,
        req: Any,
        ep_argv: List[str],
    ) -> QualificationObservation:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", req.requirement_id)
        if len(ep_argv) == 3 and ep_argv[0] == "python" and ep_argv[1] == "-m":
            mod = ep_argv[2]
            probe_code = (
                f"import importlib.util, json, sys; "
                f"spec = importlib.util.find_spec({mod!r}); "
                f"origin = (spec.origin if spec else None) or (list(spec.submodule_search_locations)[0] if spec and spec.submodule_search_locations else None); "
                f"print(json.dumps({{'kind': 'module', 'resolved': origin}})); "
                f"sys.exit(0 if spec else 1)"
            )
            mode = "module"
        else:
            script = ep_argv[0]
            probe_code = (
                f"import json, shutil, sys; "
                f"found = shutil.which({script!r}); "
                f"print(json.dumps({{'kind': 'script', 'resolved': found}})); "
                f"sys.exit(0 if found else 1)"
            )
            mode = "script"

        res = self._run_ulvo_command(
            resolved_root=resolved_root,
            target_argv=["python", "-c", probe_code],
            evidence_dir=evidence_dir,
            artifact_prefix=safe_id,
        )
        resolved_ep: Optional[str] = None
        within_env = False
        if res["exit_code"] == 0 and res["stdout"].strip():
            try:
                data = json.loads(res["stdout"].strip().splitlines()[-1])
                resolved_ep = data.get("resolved")
            except (IndexError, json.JSONDecodeError):
                resolved_ep = None

        if resolved_ep:
            ep_path = _normalize_win_path(resolved_ep)
            if ep_path is not None:
                scratch_root = (
                    ulvo_env_dir.parent.parent
                    if ulvo_env_dir is not None and ulvo_env_dir.name.lower() == "env"
                    else None
                )
                if mode == "script":
                    for allowed_root in (ulvo_env_dir, scratch_root):
                        if allowed_root is not None:
                            try:
                                ep_path.relative_to(allowed_root)
                                within_env = True
                                break
                            except ValueError:
                                continue
                else:
                    # Module must live inside ULVO env, ULVO scratch sessions root, or target project root
                    for allowed_root in (ulvo_env_dir, scratch_root, resolved_root):
                        if allowed_root is not None:
                            try:
                                ep_path.relative_to(allowed_root)
                                within_env = True
                                break
                            except ValueError:
                                continue

        from .providers import NativeExecutionProvider
        active_provider_name = "native" if isinstance(self._active_provider, NativeExecutionProvider) else "ulvo"

        return QualificationObservation(
            requirement_id=req.requirement_id,
            requirement_version=req.requirement_version,
            level=req.level,
            mandatory=req.mandatory,
            adapter_type=req.adapter_type,
            check_kind=req.check_kind,
            command_argv=res["command_argv"],
            exit_code=res["exit_code"],
            duration_ms=res["duration_ms"],
            stdout_excerpt=res["stdout"][:500],
            stderr_excerpt=res["stderr"][:500],
            stdout_path=res["stdout_path"],
            stderr_path=res["stderr_path"],
            ulvo_meta_path=res["meta_path"],
            timed_out=res["timed_out"],
            launch_error=res["launch_error"],
            extra={
                "provider": active_provider_name,
                "entrypoint_mode": mode,
                "resolved_entrypoint": resolved_ep,
                "within_ulvo_env": within_env,
                "within_env": within_env,
                "ulvo_env_dir": str(ulvo_env_dir) if ulvo_env_dir else None,
            },
        )

    def _collect_cli_observation(
        self,
        resolved_root: Path,
        evidence_dir: Path,
        req: Any,
        target_argv: List[str],
    ) -> QualificationObservation:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", req.requirement_id)
        res = self._run_ulvo_command(
            resolved_root=resolved_root,
            target_argv=target_argv,
            evidence_dir=evidence_dir,
            artifact_prefix=safe_id,
        )
        return QualificationObservation(
            requirement_id=req.requirement_id,
            requirement_version=req.requirement_version,
            level=req.level,
            mandatory=req.mandatory,
            adapter_type=req.adapter_type,
            check_kind=req.check_kind,
            command_argv=res["command_argv"],
            exit_code=res["exit_code"],
            duration_ms=res["duration_ms"],
            stdout_excerpt=res["stdout"][:500],
            stderr_excerpt=res["stderr"][:500],
            stdout_path=res["stdout_path"],
            stderr_path=res["stderr_path"],
            ulvo_meta_path=res["meta_path"],
            timed_out=res["timed_out"],
            launch_error=res["launch_error"],
        )

