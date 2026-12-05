"""Integration tests for UTAVO Phase 2 centralized deep learning numerical qualification via ULVO."""

import ctypes
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from utavo.models.qualification import QualificationVerdict, RequirementVerdict
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService


def _write_ulvo_project(root: Path, name: str, with_ulvo: bool = True) -> None:
    root.mkdir(parents=True, exist_ok=True)
    if with_ulvo:
        (root / ".ulvo").mkdir(exist_ok=True)
        (root / ".ulvo" / "manifest.toml").write_text(
            f'schema_version = 1\n\n[project]\nname = "{name}"\nversion = "0.1.0"\necosystem = "python"\n\n'
            '[runtimes]\npython = ">=3.12"\n\n[package_manager]\nname = "uv"\nrequirements = ["pyproject.toml"]\n',
            encoding="utf-8",
        )
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=61.0"]\nbuild-backend = "setuptools.build_meta"\n\n'
        f'[project]\nname = "{name}"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n',
        encoding="utf-8",
    )


def _write_dl_fixtures(root: Path) -> None:
    """Write 2 independent positive fixtures + 4 negative fixtures inside one ULVO project."""
    # Positive 1: explicit nested-loop implementation
    (root / "pos_tensor_loop.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid, inp = req['operation'], req['case_id'], req['inputs']\n"
        "a, b = inp['a'], inp['b']\n"
        "def err(code, msg):\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':code,'message':msg}}))\n"
        "    sys.exit(0)\n"
        "if op in ('elementwise_add', 'elementwise_multiply'):\n"
        "    if len(a) != len(b) or len(a[0]) != len(b[0]): err('shape_mismatch', 'Elementwise shape mismatch')\n"
        "    out = [[(a[i][j] + b[i][j]) if op == 'elementwise_add' else (a[i][j] * b[i][j]) for j in range(len(a[0]))] for i in range(len(a))]\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':out}))\n"
        "elif op == 'matmul':\n"
        "    if len(a[0]) != len(b): err('shape_mismatch', 'Matmul inner dim mismatch')\n"
        "    out = [[sum(a[i][k]*b[k][j] for k in range(len(b))) for j in range(len(b[0]))] for i in range(len(a))]\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':out}))\n"
        "else:\n"
        "    err('unsupported_op', op)\n",
        encoding="utf-8",
    )
    # Positive 2: independent zip/transpose implementation
    (root / "pos_tensor_zip.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid, a, b = req['operation'], req['case_id'], req['inputs']['a'], req['inputs']['b']\n"
        "def respond(payload): print(json.dumps({'protocol_version':'1.0','case_id':cid,**payload}))\n"
        "if op == 'elementwise_add':\n"
        "    if len(a)!=len(b) or any(len(ra)!=len(rb) for ra,rb in zip(a,b)): respond({'status':'error','error':{'code':'shape_mismatch','message':'dim error'}})\n"
        "    else: respond({'status':'ok','output':[[x+y for x,y in zip(ra,rb)] for ra,rb in zip(a,b)]})\n"
        "elif op == 'elementwise_multiply':\n"
        "    if len(a)!=len(b) or any(len(ra)!=len(rb) for ra,rb in zip(a,b)): respond({'status':'error','error':{'code':'shape_mismatch','message':'dim error'}})\n"
        "    else: respond({'status':'ok','output':[[x*y for x,y in zip(ra,rb)] for ra,rb in zip(a,b)]})\n"
        "elif op == 'matmul':\n"
        "    if len(a[0])!=len(b): respond({'status':'error','error':{'code':'shape_mismatch','message':'matmul dim error'}})\n"
        "    else:\n"
        "        bt = list(zip(*b))\n"
        "        respond({'status':'ok','output':[[sum(x*y for x,y in zip(row,col)) for col in bt] for row in a]})\n",
        encoding="utf-8",
    )
    # Negative A: wrong numerical result (+0.5 bias on matmul)
    (root / "neg_wrong_value.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid, a, b = req['operation'], req['case_id'], req['inputs']['a'], req['inputs']['b']\n"
        "if op == 'matmul':\n"
        "    if len(a[0]) != len(b): print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'shape_mismatch','message':'bad'}}))\n"
        "    else: print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[sum(a[i][k]*b[k][j] for k in range(len(b))) + 0.5 for j in range(len(b[0]))] for i in range(len(a))]}))\n"
        "else:\n"
        "    if len(a) != len(b) or len(a[0]) != len(b[0]): print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'shape_mismatch','message':'bad'}}))\n"
        "    else: print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[(a[i][j]+b[i][j]) if op=='elementwise_add' else (a[i][j]*b[i][j]) for j in range(len(a[0]))] for i in range(len(a))]}))\n",
        encoding="utf-8",
    )
    # Negative B: wrong output shape (flattened 1D / extra column)
    (root / "neg_wrong_shape.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid = req['case_id']\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[1.0]]}))\n",
        encoding="utf-8",
    )
    # Negative C: hardcoded result for [[1,2],[3,4]] @ [[5,6],[7,8]] -> [[19,22],[43,50]] only
    (root / "neg_hardcoded.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid = req['operation'], req['case_id']\n"
        "if op == 'matmul':\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[19.0, 22.0], [43.0, 50.0]]}))\n"
        "else:\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[0.0, 0.0]]}))\n",
        encoding="utf-8",
    )
    # Negative D: self-reported passed=true without output
    (root / "neg_self_report.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid = req['case_id']\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'passed':True,'tolerance':999.0}))\n",
        encoding="utf-8",
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_dl_numerical_positive_negative_approval_and_provenance(tmp_path: Path) -> None:
    db = Database(tmp_path / "dl_qual.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    dl_dir = tmp_path / "dl_suite"
    _write_ulvo_project(dl_dir, "dl_suite")
    _write_dl_fixtures(dl_dir)
    proj = proj_svc.register(dl_dir, name="TensorLib")

    # 1. Positive Product 1 (loop implementation) + 4-case approval binding test
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m pos_tensor_loop"},
    )
    plan = qual_svc.resolve_plan(proj.id)
    assert len(plan.plan_id) == 64

    # 1a. Unapproved -> BLOCKED
    r_unapp = qual_svc.execute_qualification(proj.id, approved=False)
    assert r_unapp.verdict == QualificationVerdict.BLOCKED
    assert all(r.verdict == RequirementVerdict.NOT_EXECUTED for r in r_unapp.results)

    # 1b. Approved WITHOUT plan_id -> BLOCKED (Phase 1B correction A)
    r_no_pid = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id=None)
    assert r_no_pid.verdict == QualificationVerdict.BLOCKED
    assert r_no_pid.ulvo_meta.get("missing_plan_id") is True

    # 1c. Approved with STALE plan_id -> BLOCKED
    r_stale = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id="0" * 64)
    assert r_stale.verdict == QualificationVerdict.BLOCKED
    assert r_stale.ulvo_meta.get("plan_id_mismatch") is True

    # 1d. Approved with CORRECT plan_id -> QUALIFIED
    r_pos1 = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id=plan.plan_id)
    assert r_pos1.verdict == QualificationVerdict.QUALIFIED
    assert all(r.verdict == RequirementVerdict.PASSED for r in r_pos1.results)
    assert r_pos1.provenance is not None and r_pos1.provenance.protocol_version == "1.0"
    matmul_res = next(r for r in r_pos1.results if r.requirement_id == "dl.tensor.matmul")
    assert len(matmul_res.details["cases"]) == 3
    assert matmul_res.details["cases"][0]["max_abs_diff"] == 0.0

    # 2. Positive Product 2 (independent zip/transpose implementation) -> QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m pos_tensor_zip"},
    )
    plan2 = qual_svc.resolve_plan(proj.id)
    r_pos2 = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id=plan2.plan_id)
    assert r_pos2.verdict == QualificationVerdict.QUALIFIED

    # 3. Negative Product A (wrong numerical value) -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m neg_wrong_value"},
    )
    r_neg_a = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert r_neg_a.verdict == QualificationVerdict.NOT_QUALIFIED
    mm_a = next(r for r in r_neg_a.results if r.requirement_id == "dl.tensor.matmul")
    assert mm_a.verdict == RequirementVerdict.FAILED
    assert mm_a.details["cases"][0]["max_abs_diff"] == pytest.approx(0.5)

    # 4. Negative Product B (wrong shape) -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m neg_wrong_shape"},
    )
    r_neg_b = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert r_neg_b.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_neg_b.results}["dl.tensor.shape_correctness"] == RequirementVerdict.FAILED

    # 5. Negative Product C (hardcoded example) -> NOT_QUALIFIED on generated/rectangular cases
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m neg_hardcoded"},
    )
    r_neg_c = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert r_neg_c.verdict == QualificationVerdict.NOT_QUALIFIED
    mm_c = next(r for r in r_neg_c.results if r.requirement_id == "dl.tensor.matmul")
    assert mm_c.verdict == RequirementVerdict.FAILED
    # Known 2x2 case passes, seeded/rect cases fail
    assert mm_c.details["cases"][0]["status"] == "passed"
    assert mm_c.details["cases"][1]["status"] == "failed"

    # 6. Negative Product D (self-reported passed=true without output) -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m neg_self_report"},
    )
    r_neg_d = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert r_neg_d.verdict == QualificationVerdict.NOT_QUALIFIED
    mm_d = next(r for r in r_neg_d.results if r.requirement_id == "dl.tensor.matmul")
    assert mm_d.verdict == RequirementVerdict.FAILED
    assert "passed" in mm_d.details["cases"][0]["ignored_target_fields"]

    # 7. Unsupported capability (dl.gpu_acceleration) -> BLOCKED with UNSUPPORTED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        capabilities=["dl.gpu_acceleration"],
        contract={"entrypoint": "python -m pos_tensor_loop"},
    )
    r_unsup = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert r_unsup.verdict == QualificationVerdict.BLOCKED
    assert {r.requirement_id: r.verdict for r in r_unsup.results}["dl.tensor.gpu_execution_contract"] == RequirementVerdict.UNSUPPORTED

    # 8. Historical provenance preserved after all classification changes
    reloaded = qual_svc.get_run(r_pos1.id)
    assert reloaded.plan_id == plan.plan_id
    assert reloaded.provenance is not None
    assert reloaded.provenance.classification["contract"]["entrypoint"] == "python -m pos_tensor_loop"
    assert reloaded.provenance.protocol_version == "1.0"

    # 9. Missing .ulvo/manifest.toml -> BLOCKED
    no_ulvo_dir = tmp_path / "dl_no_ulvo"
    _write_ulvo_project(no_ulvo_dir, "dl_no_ulvo", with_ulvo=False)
    nu_proj = proj_svc.register(no_ulvo_dir, name="NoUlvoDL")
    qual_svc.classify_project(
        nu_proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m pos_tensor_loop"},
    )
    r_nu = qual_svc.execute_qualification(
        nu_proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(nu_proj.id).plan_id
    )
    assert r_nu.verdict == QualificationVerdict.BLOCKED
    db.close()


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_timeout_process_tree_cleanup_terminates_spawned_child(tmp_path: Path) -> None:
    """Phase 1B Correction B: verify spawned child PID is actually terminated on timeout."""
    db = Database(tmp_path / "tree.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    tree_dir = tmp_path / "tree_app"
    _write_ulvo_project(tree_dir, "tree_app")
    pid_file = tree_dir / "child.pid"
    (tree_dir / "spawn_cli.py").write_text(
        "import pathlib, subprocess, sys, time\n"
        "a = sys.argv[1:]\n"
        "if a == ['status']:\n"
        "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"    pathlib.Path({str(pid_file)!r}).write_text(str(child.pid), encoding='utf-8')\n"
        "    time.sleep(30)\n"
        "if a == ['help']: print('Usage: spawn_cli [--help]'); sys.exit(0)\n"
        "print('bad arg', file=sys.stderr); sys.exit(2)\n",
        encoding="utf-8",
    )
    proj = proj_svc.register(tree_dir, name="TreeTimeoutCLI")
    qual_svc.classify_project(
        proj.id,
        domains=["software"],
        categories=["software.cli_application"],
        contract={
            "entrypoint": "python -m spawn_cli",
            "benign_args": ["status"],
            "help_args": ["help"],
            "invalid_args": ["bad"],
        },
    )
    plan = qual_svc.resolve_plan(proj.id)
    run = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan.plan_id, timeout_seconds=2.5
    )
    assert run.verdict == QualificationVerdict.ERROR
    assert any(o.timed_out for o in run.observations)

    # Verify child PID was spawned and is NO LONGER ALIVE after timeout cleanup
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        time.sleep(0.3)
        if sys.platform == "win32":
            SYNCHRONIZE = 0x00100000
            h = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, child_pid)
            alive = False
            if h:
                res = ctypes.windll.kernel32.WaitForSingleObject(h, 0)
                ctypes.windll.kernel32.CloseHandle(h)
                alive = res == 258
            assert alive is False, f"Spawned child PID {child_pid} survived timeout!"
    db.close()
