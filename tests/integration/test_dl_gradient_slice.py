"""Integration tests for UTAVO Phase 5 centralized automatic differentiation & gradient qualification."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from utavo.execution.bindings import load_python_callable_bridge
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


def _write_gradient_fixtures(root: Path) -> None:
    """Write 2 independent positive AD engines + 1 ordinary Python module + defective fixtures B-H."""
    # Positive A1: Dual-number forward-mode AD (structured protocol)
    (root / "pos_ad_dual.py").write_text(
        "import json, sys\n"
        "class Dual:\n"
        "    def __init__(self, v, d=0.0): self.v, self.d = float(v), float(d)\n"
        "    def __add__(self, o): return Dual(self.v + o.v, self.d + o.d)\n"
        "    def __sub__(self, o): return Dual(self.v - o.v, self.d - o.d)\n"
        "    def __mul__(self, o): return Dual(self.v * o.v, self.d * o.v + self.v * o.d)\n"
        "    def pow_int(self, n):\n"
        "        if n == 0: return Dual(1.0, 0.0)\n"
        "        return Dual(self.v ** n, n * (self.v ** (n - 1)) * self.d)\n"
        "def eval_dual(e, env):\n"
        "    if 'const' in e: return Dual(e['const'], 0.0)\n"
        "    if 'var' in e: return env[e['var']]\n"
        "    op, args = e['op'], e['args']\n"
        "    if op == 'pow': return eval_dual(args[0], env).pow_int(int(args[1]['const']))\n"
        "    a, b = eval_dual(args[0], env), eval_dual(args[1], env)\n"
        "    if op == 'add': return a + b\n"
        "    if op == 'subtract': return a - b\n"
        "    if op == 'multiply': return a * b\n"
        "    raise ValueError(op)\n"
        "req = json.loads(sys.stdin.read())\n"
        "expr, inp, wrt = req['expression'], req['inputs'], req['differentiate_with_respect_to']\n"
        "grads = {}\n"
        "val = None\n"
        "for target in wrt:\n"
        "    env = {k: Dual(v, 1.0 if k == target else 0.0) for k, v in inp.items()}\n"
        "    out = eval_dual(expr, env)\n"
        "    val = out.v\n"
        "    grads[target] = out.d\n"
        "if val is None:\n"
        "    val = eval_dual(expr, {k: Dual(v, 0.0) for k, v in inp.items()}).v\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':val,'gradients':grads}))\n",
        encoding="utf-8",
    )

    # Positive A2: Independent reverse-mode tape AD (structured protocol)
    (root / "pos_ad_tape.py").write_text(
        "import json, sys\n"
        "class Node:\n"
        "    def __init__(self, v, parents=()): self.v, self.parents, self.grad = float(v), parents, 0.0\n"
        "def build(e, env):\n"
        "    if 'const' in e: return Node(e['const'])\n"
        "    if 'var' in e: return env[e['var']]\n"
        "    op, args = e['op'], e['args']\n"
        "    if op == 'pow':\n"
        "        base = build(args[0], env)\n"
        "        n = int(args[1]['const'])\n"
        "        return Node(base.v ** n, ((base, 0.0 if n == 0 else n * (base.v ** (n - 1))),))\n"
        "    a, b = build(args[0], env), build(args[1], env)\n"
        "    if op == 'add': return Node(a.v + b.v, ((a, 1.0), (b, 1.0)))\n"
        "    if op == 'subtract': return Node(a.v - b.v, ((a, 1.0), (b, -1.0)))\n"
        "    if op == 'multiply': return Node(a.v * b.v, ((a, b.v), (b, a.v)))\n"
        "    raise ValueError(op)\n"
        "def backward(root):\n"
        "    topo, seen = [], set()\n"
        "    def dfs(u):\n"
        "        if id(u) in seen: return\n"
        "        seen.add(id(u))\n"
        "        for p, _ in u.parents: dfs(p)\n"
        "        topo.append(u)\n"
        "    dfs(root)\n"
        "    root.grad = 1.0\n"
        "    for u in reversed(topo):\n"
        "        for p, w in u.parents:\n"
        "            p.grad += u.grad * w\n"
        "req = json.loads(sys.stdin.read())\n"
        "env = {k: Node(v) for k, v in req['inputs'].items()}\n"
        "out = build(req['expression'], env)\n"
        "backward(out)\n"
        "grads = {k: env[k].grad for k in req['differentiate_with_respect_to']}\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':out.v,'gradients':grads}))\n",
        encoding="utf-8",
    )

    # Positive A3: Ordinary Python library module (zero UTAVO protocol code!)
    (root / "ordinary_autodiff_lib.py").write_text(
        "class TapeVar:\n"
        "    def __init__(self, data, edges=()): self.data, self.edges, self.grad = float(data), edges, 0.0\n"
        "def _eval(expr, env):\n"
        "    if 'const' in expr: return TapeVar(expr['const'])\n"
        "    if 'var' in expr: return env[expr['var']]\n"
        "    op, args = expr['op'], expr['args']\n"
        "    if op == 'pow':\n"
        "        b = _eval(args[0], env); p = int(args[1]['const'])\n"
        "        return TapeVar(b.data ** p, ((b, 0.0 if p == 0 else p * (b.data ** (p - 1))),))\n"
        "    l, r = _eval(args[0], env), _eval(args[1], env)\n"
        "    if op == 'add': return TapeVar(l.data + r.data, ((l, 1.0), (r, 1.0)))\n"
        "    if op == 'subtract': return TapeVar(l.data - r.data, ((l, 1.0), (r, -1.0)))\n"
        "    if op == 'multiply': return TapeVar(l.data * r.data, ((l, r.data), (r, l.data)))\n"
        "    raise ValueError(f'Unknown op {op}')\n"
        "def compute_gradients(expression, inputs, differentiate_with_respect_to):\n"
        "    env = {k: TapeVar(v) for k, v in inputs.items()}\n"
        "    out = _eval(expression, env)\n"
        "    order, vis = [], set()\n"
        "    def visit(n):\n"
        "        if id(n) in vis: return\n"
        "        vis.add(id(n))\n"
        "        for p, _ in n.edges: visit(p)\n"
        "        order.append(n)\n"
        "    visit(out)\n"
        "    out.grad = 1.0\n"
        "    for n in reversed(order):\n"
        "        for p, coeff in n.edges:\n"
        "            p.grad += n.grad * coeff\n"
        "    return {'value': out.data, 'gradients': {k: env[k].grad for k in differentiate_with_respect_to}}\n"
        "def bad_signature(only_one_arg):\n"
        "    return {'value': 0.0, 'gradients': {}}\n",
        encoding="utf-8",
    )

    # Helper preamble for defective fixtures B-H
    base_ad = (
        "import json, sys\n"
        "class Node:\n"
        "    def __init__(self, v, parents=()): self.v, self.parents, self.grad = float(v), parents, 0.0\n"
        "def build(e, env):\n"
        "    if 'const' in e: return Node(e['const'])\n"
        "    if 'var' in e: return env[e['var']]\n"
        "    op, args = e['op'], e['args']\n"
        "    if op == 'pow':\n"
        "        base = build(args[0], env); n = int(args[1]['const'])\n"
        "        return Node(base.v ** n, ((base, 0.0 if n == 0 else n * (base.v ** (n - 1))),))\n"
        "    a, b = build(args[0], env), build(args[1], env)\n"
        "    if op == 'add': return Node(a.v + b.v, ((a, 1.0), (b, 1.0)))\n"
        "    if op == 'subtract': return Node(a.v - b.v, ((a, 1.0), (b, -1.0)))\n"
        "    if op == 'multiply': return Node(a.v * b.v, ((a, b.v), (b, a.v)))\n"
        "    raise ValueError(op)\n"
        "def run_tape(req, overwrite=False, break_chain=False):\n"
        "    env = {k: Node(v) for k, v in req['inputs'].items()}\n"
        "    out = build(req['expression'], env)\n"
        "    topo, seen = [], set()\n"
        "    def dfs(u):\n"
        "        if id(u) in seen: return\n"
        "        seen.add(id(u))\n"
        "        for p, _ in u.parents: dfs(p)\n"
        "        topo.append(u)\n"
        "    dfs(out)\n"
        "    out.grad = 1.0\n"
        "    for u in reversed(topo):\n"
        "        for p, w in u.parents:\n"
        "            contrib = w if break_chain else (u.grad * w)\n"
        "            if overwrite: p.grad = contrib\n"
        "            else: p.grad += contrib\n"
        "    return out.v, {k: env[k].grad for k in req['differentiate_with_respect_to']}\n"
    )

    # Defect B: Wrong scalar derivative
    (root / "defect_b_wrong_scalar.py").write_text(
        base_ad
        + "req = json.loads(sys.stdin.read())\n"
        "v, g = run_tape(req)\n"
        "if len(req['differentiate_with_respect_to']) == 1 and 'x' in g: g['x'] = g['x'] + 2.5\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':v,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect C: Broken chain rule (drops upstream gradient multiplier)
    (root / "defect_c_broken_chain.py").write_text(
        base_ad
        + "req = json.loads(sys.stdin.read())\n"
        "v, g = run_tape(req, break_chain=True)\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':v,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect D: Broken gradient accumulation (overwrites instead of +=)
    (root / "defect_d_broken_accum.py").write_text(
        base_ad
        + "req = json.loads(sys.stdin.read())\n"
        "v, g = run_tape(req, overwrite=True)\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':v,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect E: Wrong gradient shape (adds unexpected extra key)
    (root / "defect_e_wrong_shape.py").write_text(
        base_ad
        + "req = json.loads(sys.stdin.read())\n"
        "v, g = run_tape(req)\n"
        "g['bogus_extra'] = 0.0\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':v,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect F: Hardcoded gradients (memorizes x^2+3x -> 7.0, fails seeded cases)
    (root / "defect_f_hardcoded.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "g = {k: 7.0 for k in req['differentiate_with_respect_to']}\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':10.0,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect G: Self-reported passed=true with wrong gradients
    (root / "defect_g_self_report.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "g = {k: -123.45 for k in req['differentiate_with_respect_to']}\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','passed':True,'value':0.0,'gradients':g}))\n",
        encoding="utf-8",
    )

    # Defect H: Non-finite (NaN) output
    (root / "defect_h_non_finite.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "g = {k: float('nan') for k in req['differentiate_with_respect_to']}\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','value':0.0,'gradients':g}, allow_nan=True))\n",
        encoding="utf-8",
    )


def _run_qual(
    qsvc: QualificationService,
    psvc: ProjectService,
    proj_root: Path,
    name: str,
    contract: dict,
    seed: int = 20260412,
):
    existing = [p for p in psvc.list_all() if p.path.resolve() == proj_root.resolve()]
    proj = existing[0] if existing else psvc.register(name=name, path=proj_root)
    qsvc.classify_project(
        project_id=proj.id,
        domains=["deep_learning"],
        categories=["deep_learning.automatic_differentiation_engine"],
        contract=contract,
    )
    plan = qsvc.resolve_plan(proj.id, seed=seed)
    return qsvc.execute_qualification(
        project_id=proj.id,
        approved=True,
        expected_plan_id=plan.plan_id,
        seed=seed,
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_gradient_positive_fixtures_and_python_callable_binding_and_provenance(tmp_path: Path):
    proj_root = tmp_path / "ad_workspace"
    _write_ulvo_project(proj_root, "ad_workspace")
    _write_gradient_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")

    # 1. Positive Fixture A1: Dual-number forward-mode AD (structured protocol)
    r_dual = _run_qual(
        qsvc,
        psvc,
        proj_root,
        "ad-dual-forward",
        {"entrypoint": "python", "adapter_args": ["pos_ad_dual.py"]},
    )
    assert r_dual.verdict == QualificationVerdict.QUALIFIED
    assert len(r_dual.results) == 10
    assert all(r.verdict == RequirementVerdict.PASSED for r in r_dual.results)

    # 2. Positive Fixture A2: Reverse-mode tape AD (independent implementation)
    r_tape = _run_qual(
        qsvc,
        psvc,
        proj_root,
        "ad-tape-reverse",
        {"entrypoint": "python", "adapter_args": ["pos_ad_tape.py"]},
    )
    assert r_tape.verdict == QualificationVerdict.QUALIFIED

    # 3. Positive Fixture A3: Ordinary Python library via python_callable binding
    r_bind = _run_qual(
        qsvc,
        psvc,
        proj_root,
        "ad-ordinary-callable",
        {
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "differentiate": {
                        "module": "ordinary_autodiff_lib",
                        "callable": "compute_gradients",
                        "arg_mode": "positional",
                    }
                },
            }
        },
    )
    assert r_bind.verdict == QualificationVerdict.QUALIFIED
    assert r_bind.provenance is not None
    assert r_bind.provenance.bridge_version == "1.0.0"
    assert r_bind.provenance.bridge_hash is not None
    assert r_bind.provenance.binding_summary is not None

    # Verify historical SQLite persistence & retrieval
    reloaded = qsvc.get_run(r_bind.id)
    assert reloaded.verdict == QualificationVerdict.QUALIFIED
    assert reloaded.plan_id == r_bind.plan_id
    assert reloaded.catalog_hash == r_bind.catalog_hash
    assert reloaded.provenance is not None
    assert reloaded.provenance.seed == 20260412
    assert reloaded.provenance.bridge_hash == r_bind.provenance.bridge_hash
    assert reloaded.provenance.profile_versions == {
        "deep_learning.automatic_differentiation_engine": "1.0.0"
    }

    # Verify raw bridge_meta recorded project_local & pre_import_origin_checked=True
    scalar_obs = next(
        o for o in r_bind.observations if o.check_kind == "dl.gradient.scalar_correctness"
    )
    first_raw = json.loads(scalar_obs.extra["case_observations"][0]["raw_stdout"])
    assert first_raw["bridge_meta"]["module_origin_kind"] == "project_local"
    assert first_raw["bridge_meta"]["pre_import_origin_checked"] is True


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_gradient_defective_fixtures_b_through_h_rejected(tmp_path: Path):
    proj_root = tmp_path / "ad_defects"
    _write_ulvo_project(proj_root, "ad_defects")
    _write_gradient_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")

    cases = [
        ("defect-b-scalar", "defect_b_wrong_scalar.py", "dl.gradient.scalar_correctness"),
        ("defect-c-chain", "defect_c_broken_chain.py", "dl.gradient.chain_rule"),
        ("defect-d-accum", "defect_d_broken_accum.py", "dl.gradient.accumulation"),
        ("defect-e-shape", "defect_e_wrong_shape.py", "dl.gradient.shape_correctness"),
        ("defect-f-hardcoded", "defect_f_hardcoded.py", "dl.gradient.scalar_correctness"),
        ("defect-g-self-report", "defect_g_self_report.py", "dl.gradient.scalar_correctness"),
        ("defect-h-non-finite", "defect_h_non_finite.py", "dl.gradient.finite_output"),
    ]
    for name, script, expected_failed_req in cases:
        run = _run_qual(
            qsvc,
            psvc,
            proj_root,
            name,
            {"entrypoint": "python", "adapter_args": [script]},
        )
        assert run.verdict == QualificationVerdict.NOT_QUALIFIED, f"{name} unexpectedly {run.verdict}"
        by_id = {r.requirement_id: r.verdict for r in run.results}
        assert by_id[expected_failed_req] == RequirementVerdict.FAILED, (
            f"{name} did not fail {expected_failed_req}: {by_id}"
        )


def test_bridge_signature_mismatch_and_pre_import_isolation(tmp_path: Path):
    """Verify hardened bridge distinguishes signature mismatch and blocks external modules pre-import."""
    bridge_src, _, _ = load_python_callable_bridge()
    bridge_py = tmp_path / "_bridge.py"
    bridge_py.write_text(bridge_src, encoding="utf-8")

    proj_root = tmp_path / "proj"
    proj_root.mkdir()
    (proj_root / "m.py").write_text(
        "def bad_sig(only_one): return {'value': 0.0, 'gradients': {}}\n"
        "def raises_val_err(a, b): raise ValueError('bad shape')\n",
        encoding="utf-8",
    )

    # 1. Signature mismatch must yield bridge_error:signature_mismatch even if TypeError is listed
    env_sig = {
        "request": {
            "protocol_version": "1.0",
            "case_id": "sig-1",
            "operation": "differentiate",
            "expression": {"var": "x"},
            "inputs": {"x": 1.0},
            "differentiate_with_respect_to": ["x"],
        },
        "binding_op": {
            "module": "m",
            "callable": "bad_sig",
            "arg_mode": "positional",
            "expected_input_error_types": ["ValueError", "TypeError"],
        },
        "project_root": str(proj_root),
    }
    p1 = subprocess.run(
        [sys.executable, str(bridge_py)],
        input=json.dumps(env_sig),
        text=True,
        capture_output=True,
        check=True,
    )
    out1 = json.loads(p1.stdout)
    assert out1["status"] == "bridge_error"
    assert out1["error"]["code"] == "signature_mismatch"

    # 2. ValueError from domain input rejection still yields status == 'error'
    env_val = {
        "request": {
            "protocol_version": "1.0",
            "case_id": "val-1",
            "operation": "elementwise_add",
            "inputs": {"a": [[1.0]], "b": [[1.0, 2.0]]},
        },
        "binding_op": {
            "module": "m",
            "callable": "raises_val_err",
            "arg_mode": "positional",
            "expected_input_error_types": ["ValueError"],
        },
        "project_root": str(proj_root),
    }
    p2 = subprocess.run(
        [sys.executable, str(bridge_py)],
        input=json.dumps(env_val),
        text=True,
        capture_output=True,
        check=True,
    )
    out2 = json.loads(p2.stdout)
    assert out2["status"] == "error"
    assert out2["error"]["code"] == "input_rejected:ValueError"

    # 3. External top-level module on PYTHONPATH must be rejected BEFORE import side effects execute
    ext_dir = tmp_path / "external_untrusted"
    ext_dir.mkdir()
    marker_file = ext_dir / "side_effect_ran.txt"
    (ext_dir / "ext_side_effect_mod.py").write_text(
        f"from pathlib import Path\nPath({str(marker_file)!r}).write_text('RAN', encoding='utf-8')\n"
        "def fn(a, b): return a\n",
        encoding="utf-8",
    )
    env_ext = {
        "request": {
            "protocol_version": "1.0",
            "case_id": "ext-1",
            "operation": "elementwise_add",
            "inputs": {"a": [[1.0]], "b": [[1.0]]},
        },
        "binding_op": {
            "module": "ext_side_effect_mod",
            "callable": "fn",
            "arg_mode": "positional",
        },
        "project_root": str(proj_root),
    }
    import os
    sub_env = dict(os.environ)
    sub_env["PYTHONPATH"] = str(ext_dir)
    p3 = subprocess.run(
        [sys.executable, str(bridge_py)],
        input=json.dumps(env_ext),
        text=True,
        capture_output=True,
        env=sub_env,
        check=True,
    )
    out3 = json.loads(p3.stdout)
    assert out3["status"] == "bridge_error"
    assert out3["error"]["code"] == "pre_import_isolation_violation"
    assert out3["bridge_meta"]["pre_import_origin_checked"] is True
    assert not marker_file.exists(), "External module top-level side effect must NOT execute!"
