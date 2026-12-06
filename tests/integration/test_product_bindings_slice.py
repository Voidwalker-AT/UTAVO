"""Integration tests for UTAVO Phase 4 real-product Python-callable bindings via ULVO."""

import shutil
from pathlib import Path

import pytest

from utavo.models.qualification import QualificationVerdict, RequirementVerdict
from utavo.persistence.database import Database
from utavo.services.project_service import ProjectService
from utavo.services.qualification_service import QualificationService


def _write_ulvo_project(root: Path, name: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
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


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_ordinary_python_libraries_binding_interoperability_and_parity(tmp_path: Path) -> None:
    """Qualify ordinary Python libraries (Products A-E) without any UTAVO protocol code in targets."""
    db = Database(tmp_path / "bind.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    lib_dir = tmp_path / "ordinary_libs"
    _write_ulvo_project(lib_dir, "ordinary_libs")

    # Product A: ordinary Python tensor library (positional args, ValueError on mismatch)
    (lib_dir / "ordinary_tensor.py").write_text(
        "def add(a, b):\n"
        "    if len(a) != len(b) or len(a[0]) != len(b[0]):\n"
        "        raise ValueError('add shape mismatch')\n"
        "    return [[a[i][j] + b[i][j] for j in range(len(a[0]))] for i in range(len(a))]\n\n"
        "def multiply(a, b):\n"
        "    if len(a) != len(b) or len(a[0]) != len(b[0]):\n"
        "        raise ValueError('multiply shape mismatch')\n"
        "    return [[a[i][j] * b[i][j] for j in range(len(a[0]))] for i in range(len(a))]\n\n"
        "def matmul(a, b):\n"
        "    if len(a[0]) != len(b):\n"
        "        raise ValueError('matmul inner dim mismatch')\n"
        "    return [[sum(a[i][k] * b[k][j] for k in range(len(b))) for j in range(len(b[0]))] for i in range(len(a))]\n",
        encoding="utf-8",
    )

    # Product B: independently implemented library with different module/function names & keyword args
    (lib_dir / "alt_math_lib.py").write_text(
        "class MatrixOps:\n"
        "    @staticmethod\n"
        "    def vec_add(*, a, b):\n"
        "        if len(a)!=len(b) or any(len(x)!=len(y) for x,y in zip(a,b)): raise ValueError('dim')\n"
        "        return [[u+v for u,v in zip(x,y)] for x,y in zip(a,b)]\n"
        "    @staticmethod\n"
        "    def hadamard(*, a, b):\n"
        "        if len(a)!=len(b) or any(len(x)!=len(y) for x,y in zip(a,b)): raise ValueError('dim')\n"
        "        return [[u*v for u,v in zip(x,y)] for x,y in zip(a,b)]\n"
        "    @staticmethod\n"
        "    def matrix_dot(*, a, b):\n"
        "        if len(a[0])!=len(b): raise ValueError('dim')\n"
        "        bt = list(zip(*b))\n"
        "        return [[sum(x*y for x,y in zip(r,c)) for c in bt] for r in a]\n",
        encoding="utf-8",
    )

    # Product C: defective numerical values (+0.25 bias on matmul)
    (lib_dir / "defective_val.py").write_text(
        "from ordinary_tensor import add, multiply\n"
        "def matmul(a, b):\n"
        "    if len(a[0]) != len(b): raise ValueError('dim')\n"
        "    return [[sum(a[i][k]*b[k][j] for k in range(len(b))) + 0.25 for j in range(len(b[0]))] for i in range(len(a))]\n",
        encoding="utf-8",
    )

    # Product D: defective shape & non-serializable return
    (lib_dir / "defective_shape.py").write_text(
        "def add(a, b): return [[0.0]]\n"
        "def multiply(a, b): return object()\n"
        "def matmul(a, b): return [[1.0]]\n",
        encoding="utf-8",
    )

    # Structured-protocol baseline fixture in same dir for parity comparison under same seed
    (lib_dir / "proto_tensor.py").write_text(
        "import json, sys\n"
        "from ordinary_tensor import add, multiply, matmul\n"
        "req = json.loads(sys.stdin.read())\n"
        "ops = {'elementwise_add': add, 'elementwise_multiply': multiply, 'matmul': matmul}\n"
        "try:\n"
        "    res = ops[req['operation']](req['inputs']['a'], req['inputs']['b'])\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','output':res}))\n"
        "except ValueError as e:\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'error','error':{'code':'shape','message':str(e)}}))\n",
        encoding="utf-8",
    )

    proj = proj_svc.register(lib_dir, name="OrdinaryLibs")

    # 1. Product A (ordinary Python functions) with custom seed 424242
    binding_a = {
        "binding_type": "python_callable",
        "binding_version": "1.0",
        "operations": {
            "elementwise_add": {"module": "ordinary_tensor", "callable": "add"},
            "elementwise_multiply": {"module": "ordinary_tensor", "callable": "multiply"},
            "matmul": {"module": "ordinary_tensor", "callable": "matmul"},
        },
    }
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"binding": binding_a},
    )
    plan_a = qual_svc.resolve_plan(proj.id, seed=424242)
    run_a = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan_a.plan_id, seed=424242
    )
    assert run_a.verdict == QualificationVerdict.QUALIFIED
    assert run_a.provenance is not None
    assert run_a.provenance.bridge_version == "1.0.0"
    assert run_a.provenance.bridge_hash is not None and len(run_a.provenance.bridge_hash) == 64
    assert run_a.provenance.seed == 424242
    mm_a = next(r for r in run_a.results if r.requirement_id == "dl.tensor.matmul")
    assert mm_a.details["cases"][0]["bridge_meta"]["module_origin_kind"] == "project_local"
    assert "ordinary_tensor.py" in mm_a.details["cases"][0]["bridge_meta"]["resolved_module_file"]

    # Parity check: same central requirements & seed via structured protocol
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"entrypoint": "python -m proto_tensor"},
    )
    plan_proto = qual_svc.resolve_plan(proj.id, seed=424242)
    run_proto = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan_proto.plan_id, seed=424242
    )
    assert run_proto.verdict == QualificationVerdict.QUALIFIED
    mm_proto = next(r for r in run_proto.results if r.requirement_id == "dl.tensor.matmul")
    assert mm_proto.details["cases"][0]["expected_output"] == mm_a.details["cases"][0]["expected_output"]

    # 2. Product B (dotted class staticmethods + keyword args) -> QUALIFIED
    binding_b = {
        "binding_type": "python_callable",
        "binding_version": "1.0",
        "operations": {
            "elementwise_add": {"module": "alt_math_lib", "callable": "MatrixOps.vec_add", "arg_mode": "keyword"},
            "elementwise_multiply": {"module": "alt_math_lib", "callable": "MatrixOps.hadamard", "arg_mode": "keyword"},
            "matmul": {"module": "alt_math_lib", "callable": "MatrixOps.matrix_dot", "arg_mode": "keyword"},
        },
    }
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={"binding": binding_b},
    )
    # Changed-binding approval rejection: plan_a.plan_id must be rejected!
    r_stale = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan_a.plan_id, seed=424242
    )
    assert r_stale.verdict == QualificationVerdict.BLOCKED

    plan_b = qual_svc.resolve_plan(proj.id)
    run_b = qual_svc.execute_qualification(proj.id, approved=True, expected_plan_id=plan_b.plan_id)
    assert run_b.verdict == QualificationVerdict.QUALIFIED

    # 3. Product C (defective numerical value) -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "elementwise_add": {"module": "defective_val", "callable": "add"},
                    "elementwise_multiply": {"module": "defective_val", "callable": "multiply"},
                    "matmul": {"module": "defective_val", "callable": "matmul"},
                },
            }
        },
    )
    run_c = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert run_c.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in run_c.results}["dl.tensor.matmul"] == RequirementVerdict.FAILED

    # 4. Product D (defective shape & non-serializable return) -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "elementwise_add": {"module": "defective_shape", "callable": "add"},
                    "elementwise_multiply": {"module": "defective_shape", "callable": "multiply"},
                    "matmul": {"module": "defective_shape", "callable": "matmul"},
                },
            }
        },
    )
    run_d = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert run_d.verdict == QualificationVerdict.NOT_QUALIFIED
    d_map = {r.requirement_id: r.verdict for r in run_d.results}
    assert d_map["dl.tensor.shape_correctness"] == RequirementVerdict.FAILED
    assert d_map["dl.tensor.elementwise_multiply"] == RequirementVerdict.FAILED

    # 5. Product E: missing mandatory operation mapping -> BLOCKED; wrong callable -> NOT_QUALIFIED
    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {"matmul": {"module": "ordinary_tensor", "callable": "matmul"}},
            }
        },
    )
    plan_e_miss = qual_svc.resolve_plan(proj.id)
    assert plan_e_miss.contract_issues
    run_e_miss = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=plan_e_miss.plan_id
    )
    assert run_e_miss.verdict == QualificationVerdict.BLOCKED

    qual_svc.classify_project(
        proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.tensor_computation_library"],
        contract={
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "elementwise_add": {"module": "ordinary_tensor", "callable": "does_not_exist"},
                    "elementwise_multiply": {"module": "ordinary_tensor", "callable": "multiply"},
                    "matmul": {"module": "ordinary_tensor", "callable": "matmul"},
                },
            }
        },
    )
    run_e_bad = qual_svc.execute_qualification(
        proj.id, approved=True, expected_plan_id=qual_svc.resolve_plan(proj.id).plan_id
    )
    assert run_e_bad.verdict == QualificationVerdict.NOT_QUALIFIED
    db.close()


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_import_and_environment_isolation_between_identically_named_modules(tmp_path: Path) -> None:
    """Product F: Two projects with identical module name `shared_tensor.py` resolve strictly to their own paths/envs."""
    db = Database(tmp_path / "iso_bind.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    dir1 = tmp_path / "iso_proj_1"
    dir2 = tmp_path / "iso_proj_2"
    _write_ulvo_project(dir1, "iso_bind_proj_1")
    _write_ulvo_project(dir2, "iso_bind_proj_2")

    # Project 1: correct shared_tensor.py
    (dir1 / "shared_tensor.py").write_text(
        "def add(a, b):\n"
        "    if len(a)!=len(b) or len(a[0])!=len(b[0]): raise ValueError('dim')\n"
        "    return [[a[i][j]+b[i][j] for j in range(len(a[0]))] for i in range(len(a))]\n"
        "def multiply(a, b):\n"
        "    if len(a)!=len(b) or len(a[0])!=len(b[0]): raise ValueError('dim')\n"
        "    return [[a[i][j]*b[i][j] for j in range(len(a[0]))] for i in range(len(a))]\n"
        "def matmul(a, b):\n"
        "    if len(a[0])!=len(b): raise ValueError('dim')\n"
        "    return [[sum(a[i][k]*b[k][j] for k in range(len(b))) for j in range(len(b[0]))] for i in range(len(a))]\n",
        encoding="utf-8",
    )
    # Project 2: defective shared_tensor.py (same module name!)
    (dir2 / "shared_tensor.py").write_text(
        "def add(a, b): return [[999.0]]\n"
        "def multiply(a, b): return [[999.0]]\n"
        "def matmul(a, b): return [[999.0]]\n",
        encoding="utf-8",
    )

    p1 = proj_svc.register(dir1, name="IsoShared1")
    p2 = proj_svc.register(dir2, name="IsoShared2")
    shared_binding = {
        "binding_type": "python_callable",
        "binding_version": "1.0",
        "operations": {
            "elementwise_add": {"module": "shared_tensor", "callable": "add"},
            "elementwise_multiply": {"module": "shared_tensor", "callable": "multiply"},
            "matmul": {"module": "shared_tensor", "callable": "matmul"},
        },
    }
    qual_svc.classify_project(p1.id, domains=["deep_learning"], categories=["deep_learning.tensor_computation_library"], contract={"binding": shared_binding})
    qual_svc.classify_project(p2.id, domains=["deep_learning"], categories=["deep_learning.tensor_computation_library"], contract={"binding": shared_binding})

    r1 = qual_svc.execute_qualification(p1.id, approved=True, expected_plan_id=qual_svc.resolve_plan(p1.id).plan_id)
    r2 = qual_svc.execute_qualification(p2.id, approved=True, expected_plan_id=qual_svc.resolve_plan(p2.id).plan_id)

    assert r1.verdict == QualificationVerdict.QUALIFIED
    assert r2.verdict == QualificationVerdict.NOT_QUALIFIED
    assert r1.runtime_identity.environment_id != r2.runtime_identity.environment_id

    f1 = next(r for r in r1.results if r.requirement_id == "dl.tensor.matmul").details["cases"][0]["bridge_meta"]["resolved_module_file"]
    f2 = next(r for r in r2.results if r.requirement_id == "dl.tensor.matmul").details["cases"][0]["bridge_meta"]["resolved_module_file"]
    assert "iso_proj_1" in f1 and "iso_proj_2" in f2
    assert f1 != f2
    db.close()
