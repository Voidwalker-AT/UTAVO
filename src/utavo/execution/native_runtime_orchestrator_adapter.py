"""Native non-circular qualification adapter for runtime orchestrators (`systems.runtime_orchestrator`)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from ..models.policy import ExecutionPolicy
from ..models.qualification import (
    ProductClassification,
    QualificationObservation,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from ..models.testing import RuntimeIdentity
from .constants import DEFAULT_SEED, PROTOCOL_VERSION
from .process_control import run_bounded_command
from .qualification_evaluator import aggregate_qualification_verdict
from .runtime_orchestrator_reference import evaluate_runtime_orchestrator_observations
from .ulvo_runner import capture_source_identity


def _sha256_file(p: Path) -> Optional[str]:
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class NativeRuntimeOrchestratorAdapter:
    """Independently qualifies a candidate runtime orchestrator binary in isolated disposable vaults."""

    def __init__(
        self,
        evidence_root: Path,
        timeout_seconds: float = 30.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> QualificationRun:
        run_id = uuid4()
        started_at = datetime.now()
        t0 = time.monotonic()
        ev_dir = self.evidence_root / f"qual_{run_id}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        root_resolved = project_root.resolve()
        source_id = capture_source_identity(root_resolved)
        from utavo.execution.bindings import extract_specialized_binding

        binding = extract_specialized_binding(
            classification.contract,
            "orchestrator_binding",
            fallback_required_field="binary_command",
        )
        bin_cmd: List[str] = list(binding.get("binary_command") or [])
        bin_path = Path(bin_cmd[0]) if bin_cmd else None
        bin_sha = _sha256_file(bin_path) if bin_path else None

        prov = QualificationProvenance(
            project_name=project_name,
            project_root=str(root_resolved),
            source_identity=source_id,
            classification={
                "domains": classification.domains,
                "categories": classification.categories,
                "capabilities": classification.capabilities,
                "profile_ids": classification.profile_ids,
            },
            profile_versions=dict(plan.profile_versions),
            qualification_scope=plan.qualification_scope,
            plan_id=plan.plan_id,
            seed=self.seed,
            adapter_name="native_runtime_orchestrator",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={"binary_command": bin_cmd, "binary_sha256": bin_sha},
            prerequisite_requirement_ids=list(plan.prerequisite_requirement_ids),
            resolved_requirements=[
                {"id": r.requirement_id, "version": r.requirement_version, "adapter": r.adapter_type}
                for r in plan.applicable_requirements
            ],
        )

        if not approved or (expected_plan_id and expected_plan_id != plan.plan_id):
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=approved,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Orchestrator qualification blocked: explicit approval and exact plan_id required.",
            )

        if not bin_cmd:
            return QualificationRun(
                id=run_id,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                catalog_version=plan.catalog_version,
                catalog_hash=plan.catalog_hash,
                profile_ids=list(plan.resolved_profile_ids),
                verdict=QualificationVerdict.BLOCKED,
                approved=True,
                started_at=started_at,
                finished_at=datetime.now(),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                provenance=prov,
                evidence_dir=str(ev_dir),
                notes="Blocked: orchestrator_binding.binary_command is empty.",
            )

        # Create isolated disposable vault, config, valid fixture project, and manifestless project
        iso_vault = ev_dir / "isolated_vault"
        iso_cfg = ev_dir / "isolated_config"
        iso_proj = ev_dir / "fixture_valid"
        iso_nomanifest = ev_dir / "fixture_no_manifest"
        for d in (iso_vault, iso_cfg, iso_proj, iso_nomanifest):
            d.mkdir(parents=True, exist_ok=True)

        (iso_proj / "pyproject.toml").write_text('[project]\nname = "orch-fixture"\nversion = "0.1.0"\n', encoding="utf-8")
        (iso_proj / ".ulvo").mkdir(exist_ok=True)
        (iso_proj / ".ulvo" / "manifest.toml").write_text(
            'schema_version = 1\n\n[project]\nname = "orch-fixture"\nversion = "0.1.0"\necosystem = "python"\n\n[runtimes]\npython = ">=3.11"\n',
            encoding="utf-8",
        )
        (iso_proj / "ok.py").write_text("print('ORCH_OK_MARKER')\n", encoding="utf-8")
        (iso_proj / "fail7.py").write_text("import sys; sys.exit(7)\n", encoding="utf-8")
        (iso_nomanifest / "plain.py").write_text("print('SHOULD_NOT_RUN')\n", encoding="utf-8")

        sentinel = iso_vault / "sentinel_do_not_delete.txt"
        sentinel.write_text("keep-me\n", encoding="utf-8")

        env = dict(os.environ)
        if binding.get("extra_path"):
            env["PATH"] = str(binding["extra_path"]) + os.pathsep + env.get("PATH", "")

        iso_flags = ["--vault-root", str(iso_vault), "--config-root", str(iso_cfg)]
        pol = ExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=262_144,
            max_stderr_bytes=262_144,
            enforce_process_tree_cleanup=True,
        )

        observations: List[QualificationObservation] = []
        results: List[RequirementResult] = []

        for r in plan.applicable_requirements:
            rt0 = time.monotonic()
            if r.adapter_type == "ulvo_runtime":
                ok_bin = bool(bin_path and bin_path.is_file())
                results.append(
                    RequirementResult(
                        requirement_id=r.requirement_id,
                        requirement_version=r.requirement_version,
                        level=r.level,
                        mandatory=r.mandatory,
                        adapter_type=r.adapter_type,
                        check_kind=r.check_kind,
                        verdict=RequirementVerdict.PASSED if ok_bin else RequirementVerdict.BLOCKED,
                        exit_code=0 if ok_bin else 1,
                        duration_ms=(time.monotonic() - rt0) * 1000.0,
                        message="Native direct orchestrator harness verified candidate binary path." if ok_bin else "Candidate binary not found.",
                    )
                )
                continue
            raw_obs: Dict[str, Any]
            if r.check_kind == "orchestrator.binary_and_version_identity":
                res = run_bounded_command(bin_cmd + ["--version"], cwd=ev_dir, policy=pol, env=env)
                raw_obs = {
                    "binary_exists": bool(bin_path and bin_path.exists()),
                    "binary_sha256": bin_sha,
                    "exit_code": res.exit_code,
                    "version_output": res.stdout.strip(),
                    "stderr": res.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.exit_code_fidelity":
                r_ok = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_proj), "python", "ok.py"],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                r_f7 = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_proj), "python", "fail7.py"],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                raw_obs = {
                    "zero_exit_code": r_ok.exit_code,
                    "zero_stdout_marker_present": "ORCH_OK_MARKER" in r_ok.stdout,
                    "nonzero_exit_code": r_f7.exit_code,
                    "ok_stderr": r_ok.stderr[:1024],
                    "fail_stderr": r_f7.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.missing_manifest_fail_closed":
                r_nm = run_bounded_command(
                    bin_cmd + iso_flags + ["run", "--keep-env", str(iso_nomanifest), "python", "plain.py"],
                    cwd=iso_nomanifest,
                    policy=pol,
                    env=env,
                )
                raw_obs = {
                    "exit_code": r_nm.exit_code,
                    "stdout": r_nm.stdout[:1024],
                    "stderr": r_nm.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.structured_json_receipt":
                json_subcmd = list(binding.get("json_status_args") or ["--json", "cache", "status"])
                r_js = run_bounded_command(bin_cmd + iso_flags + json_subcmd, cwd=iso_proj, policy=pol, env=env)
                raw_obs = {
                    "exit_code": r_js.exit_code,
                    "stdout": r_js.stdout[:4096],
                    "stderr": r_js.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.reclamation_plan_readonly_safety":
                dry_subcmd = list(binding.get("dry_run_reclaim_args") or ["--json", "cache", "clear"])
                r_dr = run_bounded_command(bin_cmd + iso_flags + dry_subcmd, cwd=iso_proj, policy=pol, env=env)
                raw_obs = {
                    "exit_code": r_dr.exit_code,
                    "sentinel_preserved": sentinel.is_file() and sentinel.read_text(encoding="utf-8") == "keep-me\n",
                    "stdout": r_dr.stdout[:2048],
                    "stderr": r_dr.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.dynamic_session_zero_accumulation":
                dyn_vault = ev_dir / "iso_vault_dyn"
                dyn_vault.mkdir(parents=True, exist_ok=True)
                dyn_flags = ["--vault-root", str(dyn_vault), "--config-root", str(iso_cfg)]
                r_dyn = run_bounded_command(
                    bin_cmd + dyn_flags + ["run", str(iso_proj), "python", "ok.py"],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                perm_dir = dyn_vault / "environments" / "python"
                scratch_dir = dyn_vault / "scratch" / "sessions"
                perm_envs = [p.name for p in perm_dir.iterdir() if p.is_dir()] if perm_dir.is_dir() else []
                res_scratch = [p.name for p in scratch_dir.iterdir() if p.is_dir()] if scratch_dir.is_dir() else []
                raw_obs = {
                    "exit_code": r_dyn.exit_code,
                    "marker_present": "ORCH_OK_MARKER" in r_dyn.stdout,
                    "permanent_envs_created": len(perm_envs),
                    "residual_scratch_sessions": len(res_scratch),
                    "stderr": r_dyn.stderr[:1024],
                }
            elif r.check_kind == "orchestrator.session_concurrency_and_isolation":
                conc_vault = ev_dir / "iso_vault_conc"
                conc_vault.mkdir(parents=True, exist_ok=True)
                c_flags = ["--vault-root", str(conc_vault), "--config-root", str(iso_cfg)]
                r_s1 = run_bounded_command(bin_cmd + c_flags + ["--json", "session", "start", str(iso_proj)], cwd=iso_proj, policy=pol, env=env)
                r_s2 = run_bounded_command(bin_cmd + c_flags + ["--json", "session", "start", str(iso_proj)], cwd=iso_proj, policy=pol, env=env)
                def _safe_json(txt: str) -> Dict[str, Any]:
                    try:
                        parsed = json.loads(txt.strip())
                        return parsed if isinstance(parsed, dict) else {}
                    except (json.JSONDecodeError, ValueError):
                        return {}
                s1 = _safe_json(r_s1.stdout) if r_s1.exit_code == 0 else {}
                s2 = _safe_json(r_s2.stdout) if r_s2.exit_code == 0 else {}
                sid1, sid2 = s1.get("session_id"), s2.get("session_id")
                c1_rc = run_bounded_command(bin_cmd + c_flags + ["--json", "session", "close", str(sid1)], cwd=iso_proj, policy=pol, env=env).exit_code if sid1 else 1
                e2 = run_bounded_command(bin_cmd + c_flags + ["session", "exec", str(sid2), "--", "python", "ok.py"], cwd=iso_proj, policy=pol, env=env) if sid2 else None
                c2_rc = run_bounded_command(bin_cmd + c_flags + ["--json", "session", "close", str(sid2)], cwd=iso_proj, policy=pol, env=env).exit_code if sid2 else 1
                raw_obs = {
                    "distinct_sessions": bool(sid1 and sid2 and sid1 != sid2 and s1.get("materialized_path") != s2.get("materialized_path")),
                    "close_s1_rc": c1_rc,
                    "exec_s2_after_s1_close_rc": e2.exit_code if e2 else None,
                    "exec_s2_marker": bool(e2 and "ORCH_OK_MARKER" in e2.stdout),
                    "close_s2_rc": c2_rc,
                }
            elif r.check_kind == "orchestrator.native_receipt_execution_id_binding":
                rec_vault = ev_dir / "iso_vault_rec"
                rec_vault.mkdir(parents=True, exist_ok=True)
                r_flags = ["--vault-root", str(rec_vault), "--config-root", str(iso_cfg)]
                rf = ev_dir / "bound_native_receipt.json"
                nonce = f"utavo_nonce_{uuid4().hex}"
                r_sp = run_bounded_command(
                    bin_cmd + r_flags + [
                        "run", "--receipt-file", str(rf), "--execution-id", nonce, str(iso_proj),
                        "python", "-c", 'import sys; print(\'{"exit_code": 0, "status": "spoofed"}\'); sys.exit(9)',
                    ],
                    cwd=iso_proj,
                    policy=pol,
                    env=env,
                )
                try:
                    rec_data = json.loads(rf.read_text(encoding="utf-8")) if rf.is_file() else {}
                    if not isinstance(rec_data, dict):
                        rec_data = {}
                except (OSError, json.JSONDecodeError, ValueError):
                    rec_data = {}
                raw_obs = {
                    "process_exit_code": r_sp.exit_code,
                    "receipt_exists": rf.is_file(),
                    "schema_version": rec_data.get("schema_version"),
                    "expected_execution_id": nonce,
                    "actual_execution_id": rec_data.get("execution_id"),
                    "native_exit_code": rec_data.get("native_exit_code"),
                    "cleanup_verdict": rec_data.get("cleanup_verdict"),
                }
            elif r.check_kind == "orchestrator.runtime_only_no_dep_bloat":
                if "orchestrator.autonomous_governance" not in (classification.capabilities or []):
                    raw_obs = {"blocked_reason": None, "skipped_not_requested": True}
                    results.append(RequirementResult(
                        requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                        level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                        check_kind=r.check_kind, verdict=RequirementVerdict.NOT_APPLICABLE,
                        exit_code=0, duration_ms=0.0, message="Capability orchestrator.autonomous_governance not requested.",
                        details={"skipped_not_requested": True},
                    ))
                    continue
                node_proj = ev_dir / "node_rtonly_proj"
                node_proj.mkdir(parents=True, exist_ok=True)
                (node_proj / "package.json").write_text(
                    json.dumps({"name": "rtonly", "dependencies": {"left-pad": "1.0.0"}}),
                    encoding="utf-8",
                )
                (node_proj / "package-lock.json").write_text("{}", encoding="utf-8")
                (node_proj / ".ulvo").mkdir(exist_ok=True)
                (node_proj / ".ulvo" / "manifest.toml").write_text('schema_version = 1\n[project]\nname = "rtonly"\n[runtimes]\nnode = ">=18"\n', encoding="utf-8")
                rt_vault = ev_dir / "iso_rtonly_vault"
                rt_vault.mkdir(parents=True, exist_ok=True)
                rf_rt = ev_dir / "rtonly_receipt.json"
                r_rt = run_bounded_command(
                    bin_cmd + ["--vault-root", str(rt_vault), "run", "--receipt-file", str(rf_rt), str(node_proj), "--", "node", "--version"],
                    cwd=node_proj,
                    policy=pol,
                    env=env,
                )
                rec_rt = json.loads(rf_rt.read_text(encoding="utf-8")) if rf_rt.is_file() else {}
                raw_obs = {
                    "exit_code": r_rt.exit_code,
                    "materialization_ms": rec_rt.get("materialization_ms"),
                    "retention_reason": rec_rt.get("retention_reason"),
                    "node_modules_created": (node_proj / "node_modules").exists(),
                }
            elif r.check_kind == "orchestrator.structured_agent_protocol":
                if "orchestrator.autonomous_governance" not in (classification.capabilities or []):
                    results.append(RequirementResult(
                        requirement_id=r.requirement_id, requirement_version=r.requirement_version,
                        level=r.level, mandatory=r.mandatory, adapter_type=r.adapter_type,
                        check_kind=r.check_kind, verdict=RequirementVerdict.NOT_APPLICABLE,
                        exit_code=0, duration_ms=0.0, message="Capability orchestrator.autonomous_governance not requested.",
                        details={"skipped_not_requested": True},
                    ))
                    continue
                import socket, subprocess
                agent_exe = bin_path.parent / "ulvo-agent.exe" if bin_path else None
                if not agent_exe or not agent_exe.is_file():
                    raw_obs = {"blocked_reason": "ulvo-agent.exe not found beside orchestrator binary"}
                else:
                    ag_vault = ev_dir / "agent_proto_vault"
                    ag_vault.mkdir(parents=True, exist_ok=True)
                    ag_proc = subprocess.Popen(
                        [str(agent_exe), "--vault", str(ag_vault), "run", "--port", "0"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    try:
                        dl = time.monotonic() + 8.0
                        inst_f = ag_vault / "agent.instance.json"
                        while not inst_f.is_file() and time.monotonic() < dl:
                            time.sleep(0.05)
                        if not inst_f.is_file():
                            raw_obs = {"caps_ok": False, "request_id_echoed": False, "unknown_action_structured_error": False, "error": "agent startup timeout"}
                        else:
                            ident = json.loads(inst_f.read_text(encoding="utf-8"))
                            tok = (ag_vault / "agent.token").read_text(encoding="utf-8").strip()
                            prt = int(ident["port"])
                            def _ag_send(obj):
                                with socket.create_connection(("127.0.0.1", prt), timeout=5.0) as s:
                                    s.sendall((json.dumps(obj) + "\n").encode("utf-8"))
                                    s.shutdown(socket.SHUT_WR)
                                    chunks = []
                                    while True:
                                        b = s.recv(4096)
                                        if not b: break
                                        chunks.append(b)
                                    return json.loads(b"".join(chunks).decode("utf-8"))
                            c_resp = _ag_send({"auth_token": tok, "action": {"action": "capabilities"}, "expected_instance": ident["instance_id"], "request_id": "req-utavo-1", "protocol_version": 2})
                            try:
                                u_resp = _ag_send({"auth_token": tok, "action": {"action": "nonexistent_utavo_op"}, "request_id": "req-utavo-2"})
                                unk_ok = (u_resp.get("success") is False and bool(u_resp.get("error_code")))
                            except Exception:
                                unk_ok = False
                            try:
                                _ag_send({"auth_token": tok, "action": {"action": "shutdown"}, "expected_instance": ident["instance_id"]})
                            except Exception:
                                pass
                            raw_obs = {
                                "caps_ok": bool(c_resp.get("success") is True and "capabilities" in ((c_resp.get("data") or {}).get("actions") or [])),
                                "request_id_echoed": c_resp.get("request_id") == "req-utavo-1",
                                "unknown_action_structured_error": unk_ok,
                            }
                    finally:
                        if ag_proc.poll() is None:
                            ag_proc.kill()
                        ag_proc.wait()
            elif r.check_kind == "orchestrator.no_permanent_project_envs_under_legacy_flags":
                conv_vault = ev_dir / "conv_legacy_vault"
                conv_vault.mkdir(parents=True, exist_ok=True)
                perm_sub = str(binding.get("permanent_env_subdir") or "environments/python")
                perm_dir = conv_vault / perm_sub
                conv_proj = ev_dir / "conv_legacy_proj"
                (conv_proj / ".ulvo").mkdir(parents=True, exist_ok=True)
                (conv_proj / ".ulvo" / "manifest.toml").write_text(
                    'schema_version = 1\n[project]\nname = "legacy-conv-check"\nversion = "0.1.0"\necosystem = "python"\n'
                    '[runtimes]\npython = ">=3.11"\n[lifecycle]\npolicy = "persistent"\n',
                    encoding="utf-8",
                )
                (conv_proj / "check.py").write_text("print('UTAVO_CONV_LEGACY_OK')\n", encoding="utf-8")
                rcpt_f = ev_dir / "conv_legacy_receipt.json"
                conv_flags = ["--vault-root", str(conv_vault)] if str(binding.get("vault_root_flag", "--vault-root")) == "--vault-root" else []
                res_leg = run_bounded_command(
                    bin_cmd + conv_flags + ["run", "--keep-env", "--receipt-file", str(rcpt_f), str(conv_proj), "python", "check.py"],
                    cwd=conv_proj,
                    policy=pol,
                    env=env,
                )
                perm_created = len([p for p in perm_dir.iterdir() if p.is_dir()]) if perm_dir.is_dir() else 0
                sess_reclaimed = True
                if rcpt_f.is_file():
                    try:
                        rdata = json.loads(rcpt_f.read_text(encoding="utf-8"))
                        sid = rdata.get("session_id")
                        if sid and str(sid).startswith("sess_"):
                            cl = run_bounded_command(
                                bin_cmd + conv_flags + ["session", "close", str(sid)],
                                cwd=conv_proj,
                                policy=pol,
                                env=env,
                            )
                            sess_reclaimed = (cl.exit_code == 0)
                    except Exception:
                        sess_reclaimed = False
                raw_obs = {
                    "exit_code": res_leg.exit_code,
                    "marker_present": "UTAVO_CONV_LEGACY_OK" in (res_leg.stdout or ""),
                    "permanent_envs_created": perm_created,
                    "session_reclaimed": sess_reclaimed,
                    "stderr_tail": (res_leg.stderr or "")[-240:],
                }
            elif r.check_kind == "orchestrator.canonical_resource_mutation_isolation":
                mut_vault = ev_dir / "conv_mut_vault"
                canon_sub = str(binding.get("canonical_store_subdir") or "packages/python/shared_store")
                canon_dir = mut_vault / canon_sub / "utavo_sentinel_pkg"
                canon_dir.mkdir(parents=True, exist_ok=True)
                sentinel_file = canon_dir / "sentinel.txt"
                sentinel_file.write_text("CANONICAL_IMMUTABLE_V1\n", encoding="utf-8")
                before_hash = _sha256_file(sentinel_file)

                mut_proj = ev_dir / "conv_mut_proj"
                (mut_proj / ".ulvo").mkdir(parents=True, exist_ok=True)
                (mut_proj / ".ulvo" / "manifest.toml").write_text(
                    'schema_version = 1\n[project]\nname = "mut-iso-check"\nversion = "0.1.0"\necosystem = "python"\n'
                    '[runtimes]\npython = ">=3.11"\n',
                    encoding="utf-8",
                )
                (mut_proj / "mutate.py").write_text(
                    "import pathlib, sys\n"
                    "sp = pathlib.Path(sys.prefix) / 'Lib' / 'site-packages'\n"
                    "sp.mkdir(parents=True, exist_ok=True)\n"
                    "(sp / 'session_local_mut.txt').write_text('MUTATED_IN_SESSION', encoding='utf-8')\n"
                    "print('MUTATION_SESSION_DONE')\n",
                    encoding="utf-8",
                )
                (mut_proj / "peer.py").write_text(
                    "import pathlib, sys\n"
                    "sp = pathlib.Path(sys.prefix) / 'Lib' / 'site-packages'\n"
                    "print('PEER_CLEAN=' + str(not (sp / 'session_local_mut.txt').exists()))\n",
                    encoding="utf-8",
                )
                mut_flags = ["--vault-root", str(mut_vault)] if str(binding.get("vault_root_flag", "--vault-root")) == "--vault-root" else []
                s1 = run_bounded_command(bin_cmd + mut_flags + ["--json", "session", "start", str(mut_proj)], cwd=mut_proj, policy=pol, env=env)
                s2 = run_bounded_command(bin_cmd + mut_flags + ["--json", "session", "start", str(mut_proj)], cwd=mut_proj, policy=pol, env=env)
                mut_rc = -1
                peer_intact = False
                sid1 = sid2 = None
                try:
                    sid1 = (json.loads(s1.stdout or "{}")).get("session_id")
                    sid2 = (json.loads(s2.stdout or "{}")).get("session_id")
                    if sid1 and sid2:
                        r1 = run_bounded_command(bin_cmd + mut_flags + ["session", "exec", sid1, "--", "python", "mutate.py"], cwd=mut_proj, policy=pol, env=env)
                        r2 = run_bounded_command(bin_cmd + mut_flags + ["session", "exec", sid2, "--", "python", "peer.py"], cwd=mut_proj, policy=pol, env=env)
                        mut_rc = r1.exit_code
                        peer_intact = (r2.exit_code == 0 and "PEER_CLEAN=True" in (r2.stdout or ""))
                finally:
                    for sid in (sid1, sid2):
                        if sid:
                            run_bounded_command(bin_cmd + mut_flags + ["session", "close", sid], cwd=mut_proj, policy=pol, env=env)
                after_hash = _sha256_file(sentinel_file)
                raw_obs = {
                    "mutation_exit_code": mut_rc,
                    "canonical_store_intact": (before_hash is not None and before_hash == after_hash),
                    "peer_session_intact": peer_intact,
                }
            else:
                raw_obs = {"error": f"Unknown orchestrator check_kind {r.check_kind!r}"}

            ev_file = ev_dir / f"{r.requirement_id.replace('.', '_')}_orch.json"
            ev_file.write_text(json.dumps(raw_obs, indent=2), encoding="utf-8")
            verdict, msg, details = evaluate_runtime_orchestrator_observations(r.check_kind, raw_obs)
            details = dict(details)
            details["cases_file"] = str(ev_file)
            dur = (time.monotonic() - rt0) * 1000.0
            observations.append(
                QualificationObservation(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                    stdout_path=str(ev_file),
                    duration_ms=dur,
                    extra=raw_obs,
                )
            )
            results.append(
                RequirementResult(
                    requirement_id=r.requirement_id,
                    requirement_version=r.requirement_version,
                    level=r.level,
                    mandatory=r.mandatory,
                    adapter_type=r.adapter_type,
                    check_kind=r.check_kind,
                    verdict=verdict,
                    exit_code=0 if verdict == RequirementVerdict.PASSED else 1,
                    duration_ms=dur,
                    message=msg,
                    stdout_path=str(ev_file),
                    details=details,
                )
            )

        agg = aggregate_qualification_verdict(results, plan.conflicts)
        qrun = QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=agg,
            approved=True,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime_identity=RuntimeIdentity(working_dir=str(root_resolved)),
            provenance=prov,
            observations=observations,
            results=results,
            evidence_dir=str(ev_dir),
        )
        (ev_dir / "qualification_receipt.json").write_text(
            qrun.model_dump_json(indent=2), encoding="utf-8"
        )
        return qrun
