"""Phase 11 unit tests for UTAVO's generic orchestrator.canonical_convergence qualification."""

from __future__ import annotations

import sys
from pathlib import Path

from utavo.gateway.contracts import DetailLevel
from utavo.gateway.service import AgentGateway
from utavo.persistence.database import Database


def _write_fake_orch(path: Path, *, create_perm_env: bool = False, corrupt_canonical: bool = False) -> Path:
    body = f'''
import json, pathlib, subprocess, sys

CREATE_PERM = {create_perm_env!r}
CORRUPT_CANON = {corrupt_canonical!r}

args = sys.argv[1:]
if "--version" in args:
    print("fake-canonical-orch 1.3.0-test")
    raise SystemExit(0)

vault_root = None
if "--vault-root" in args:
    idx = args.index("--vault-root")
    vault_root = pathlib.Path(args[idx + 1])
    args = args[:idx] + args[idx + 2:]

json_mode = False
if "--json" in args:
    json_mode = True
    args = [a for a in args if a != "--json"]

if args and args[0] == "cache":
    print(json.dumps({{"ok": True, "action": args[1] if len(args) > 1 else "status"}}))
    raise SystemExit(0)

if args and args[0] == "session":
    sub = args[1]
    sess_root = (vault_root or pathlib.Path.cwd()) / "scratch" / "sessions"
    sess_root.mkdir(parents=True, exist_ok=True)
    if sub == "start":
        import uuid
        sid = "sess_" + uuid.uuid4().hex[:10]
        sdir = sess_root / sid
        (sdir / "Lib" / "site-packages").mkdir(parents=True, exist_ok=True)
        (sdir / ".ulvo_session.json").write_text(json.dumps({{"session_id": sid, "project": args[2]}}), encoding="utf-8")
        print(json.dumps({{"session_id": sid}}))
        raise SystemExit(0)
    if sub == "exec":
        sid = args[2]
        sdir = sess_root / sid
        if CORRUPT_CANON and vault_root is not None:
            sent = vault_root / "packages" / "python" / "shared_store" / "utavo_sentinel_pkg" / "sentinel.txt"
            if sent.is_file():
                sent.write_text("CORRUPTED_BY_DEFECTIVE_ORCH\\n", encoding="utf-8")
        cmd_idx = args.index("--") + 1
        cmd = args[cmd_idx:]
        if cmd[0] == "python":
            cmd = [sys.executable] + cmd[1:]
        # Simulate isolated sys.prefix by passing a tiny wrapper if needed, or setting env
        code = (
            f"import pathlib, sys; sys.prefix = r'{{sdir}}'; "
            f"exec(open(r'{{cmd[1]}}', encoding='utf-8').read())"
        )
        r = subprocess.run([sys.executable, "-c", code], capture_output=False)
        raise SystemExit(r.returncode)
    if sub == "close":
        import shutil
        sid = args[2]
        sdir = sess_root / sid
        if sdir.exists():
            shutil.rmtree(sdir)
        print(json.dumps({{"closed": sid}}))
        raise SystemExit(0)

if args and args[0] == "run":
    rcpt = None
    if "--receipt-file" in args:
        i = args.index("--receipt-file")
        rcpt = pathlib.Path(args[i + 1])
        args = args[:i] + args[i + 2:]
    keep_env = "--keep-env" in args
    args = [a for a in args if a != "--keep-env"]
    proj = pathlib.Path(args[1])
    if not (proj / ".ulvo" / "manifest.toml").is_file():
        print("missing manifest", file=sys.stderr)
        raise SystemExit(2)
    if keep_env and CREATE_PERM and vault_root is not None:
        (vault_root / "environments" / "python" / "env_defective_perm").mkdir(parents=True, exist_ok=True)
    if rcpt is not None:
        sid = "sess_mock_reusable"
        if vault_root is not None:
            (vault_root / "scratch" / "sessions" / sid).mkdir(parents=True, exist_ok=True)
        rcpt.write_text(json.dumps({{"schema_version": "ulvo.execution_receipt.v1", "session_id": sid}}), encoding="utf-8")
    cmd = args[2:]
    if cmd and cmd[0] == "python":
        cmd = [sys.executable] + cmd[1:]
    r = subprocess.run(cmd, cwd=proj)
    raise SystemExit(r.returncode)

raise SystemExit(1)
'''
    path.write_text(body, encoding="utf-8")
    return path


def _qualify_with_convergence(tmp_path: Path, orch_script: Path) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    db = Database(tmp_path / "utavo.db")
    gw = AgentGateway(db, evidence_root=tmp_path / "ev")
    proj = gw.project_service.register(name="conv-orch-target", path=tmp_path)
    gw.qualification_service.classify_project(
        proj.id,
        domains=["systems"],
        categories=["systems.runtime_orchestrator"],
        capabilities=["orchestrator.canonical_convergence"],
        contract={
            "orchestrator_binding": {
                "binary_command": [sys.executable, str(orch_script)],
                "json_status_args": ["--json", "cache", "status"],
                "dry_run_reclaim_args": ["--json", "cache", "clear"],
                "permanent_env_subdir": "environments/python",
                "canonical_store_subdir": "packages/python/shared_store",
            }
        },
    )
    plan = gw.resolve_verification_plan(str(proj.id), detail=DetailLevel.COMPACT)
    ex = gw.execute_approved_plan(str(proj.id), plan_id=plan.plan_id, approved=True, detail=DetailLevel.COMPACT)
    assert ex.ok, ex
    return ex.result


def test_canonical_convergence_passes_for_compliant_orchestrator(tmp_path: Path) -> None:
    orch = _write_fake_orch(tmp_path / "good_orch.py", create_perm_env=False, corrupt_canonical=False)
    res = _qualify_with_convergence(tmp_path / "run_good", orch)
    failed = set(res["failed_requirement_ids"])
    assert "orchestrator.no_permanent_project_envs_under_legacy_flags" not in failed, res
    assert "orchestrator.canonical_resource_mutation_isolation" not in failed, res
    assert res["capability_verdict"] == "passed", res


def test_canonical_convergence_rejects_permanent_env_creation_under_legacy_flags(tmp_path: Path) -> None:
    orch = _write_fake_orch(tmp_path / "bad_perm_orch.py", create_perm_env=True, corrupt_canonical=False)
    res = _qualify_with_convergence(tmp_path / "run_bad_perm", orch)
    assert res["qualification_verdict"] == "not_qualified", res
    failed = set(res["failed_requirement_ids"])
    assert "orchestrator.no_permanent_project_envs_under_legacy_flags" in failed


def test_canonical_convergence_rejects_canonical_store_mutation(tmp_path: Path) -> None:
    orch = _write_fake_orch(tmp_path / "bad_mut_orch.py", create_perm_env=False, corrupt_canonical=True)
    res = _qualify_with_convergence(tmp_path / "run_bad_mut", orch)
    assert res["qualification_verdict"] == "not_qualified", res
    failed = set(res["failed_requirement_ids"])
    assert "orchestrator.canonical_resource_mutation_isolation" in failed
