"""Integration tests for UTAVO Phase 6 centralized training & optimization qualification."""

import json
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


_COMMON_CORE = r'''
import json, sys

def do_forward(model, x):
    cur = x
    for layer in model["layers"]:
        w, b, act = layer["weights"], layer["bias"], layer["activation"]
        nxt = []
        for row in cur:
            out_r = []
            for j in range(len(w)):
                v = b[j] + sum(w[j][k] * row[k] for k in range(len(w[0])))
                if act == "relu" and v < 0:
                    v = 0.0
                out_r.append(v)
            nxt.append(out_r)
        cur = nxt
    return cur

class Dual:
    def __init__(self, v, d=0.0):
        self.v, self.d = float(v), float(d)
    def __add__(self, o): return Dual(self.v + o.v, self.d + o.d)
    def __sub__(self, o): return Dual(self.v - o.v, self.d - o.d)
    def __mul__(self, o): return Dual(self.v * o.v, self.d * o.v + self.v * o.d)
    def pow_int(self, n):
        if n == 0: return Dual(1.0, 0.0)
        return Dual(self.v ** n, n * (self.v ** (n - 1)) * self.d)

def _eval_dual(e, env):
    if "const" in e: return Dual(e["const"], 0.0)
    if "var" in e: return env[e["var"]]
    op, args = e["op"], e["args"]
    if op == "pow": return _eval_dual(args[0], env).pow_int(int(args[1]["const"]))
    a, b = _eval_dual(args[0], env), _eval_dual(args[1], env)
    if op == "add": return a + b
    if op == "subtract": return a - b
    if op == "multiply": return a * b
    raise ValueError(op)

def do_diff(expr, inp, wrt):
    grads, val = {}, None
    for t in wrt:
        env = {k: Dual(v, 1.0 if k == t else 0.0) for k, v in inp.items()}
        out = _eval_dual(expr, env)
        val = out.v
        grads[t] = out.d
    return val, grads

def _pred(params, xi):
    if isinstance(xi, (int, float)):
        return params["w"] * float(xi) + params.get("b", 0.0)
    return params.get("b", 0.0) + sum(params[f"w{j}"] * float(v) for j, v in enumerate(xi))

def _mse(params, ds):
    xs, ys = ds["x"], ds["y"]
    return sum((_pred(params, xi) - float(yi)) ** 2 for xi, yi in zip(xs, ys)) / float(len(xs))

def _grad(params, ds):
    xs, ys = ds["x"], ds["y"]
    n = float(len(xs))
    g = {k: 0.0 for k in params}
    for xi, yi in zip(xs, ys):
        c = (2.0 / n) * (_pred(params, xi) - float(yi))
        if isinstance(xi, (int, float)):
            g["w"] += c * float(xi)
        else:
            for j, v in enumerate(xi):
                g[f"w{j}"] += c * float(v)
        if "b" in g:
            g["b"] += c
    return g

def do_train(model, ds, loss_name, opt, steps, frozen, mode="ok"):
    cur = {k: float(v) for k, v in model["parameters"].items()}
    lr = float(opt["learning_rate"])
    if mode == "wrong_lr":
        lr = 0.01
    frz = set(frozen or [])
    init_l = _mse(cur, ds)
    if mode == "wrong_loss":
        init_l = init_l + 5.0
    step_losses = [init_l]
    step_params = []
    g1, u1 = None, None
    for s in range(1, int(steps) + 1):
        g = _grad(cur, ds)
        if mode == "wrong_grad":
            g = {k: v + 3.0 for k, v in g.items()}
        nxt = {}
        for k, v in cur.items():
            if mode == "no_update":
                nxt[k] = v
            elif k in frz and mode != "mutate_frozen":
                nxt[k] = v
            elif mode == "ascent":
                nxt[k] = v + lr * g[k]
            else:
                nxt[k] = v - lr * g[k]
        if mode == "bad_multistep" and s == 2:
            for k in nxt:
                nxt[k] = nxt[k] + 1.5
        la = _mse(nxt, ds)
        if mode == "wrong_loss":
            la = la + 5.0
        if s == 1:
            g1, u1 = dict(g), dict(nxt)
        step_params.append(dict(nxt))
        step_losses.append(la)
        cur = nxt
    res = {
        "initial_loss": init_l,
        "gradients": g1,
        "updated_parameters": u1,
        "step_losses": step_losses,
        "step_parameters": step_params,
        "final_parameters": dict(cur),
        "final_loss": step_losses[-1],
    }
    if mode == "hardcoded":
        keys = list(cur.keys())
        z = {k: 1.0 for k in keys}
        res = {
            "initial_loss": 16.0,
            "gradients": {k: -16.0 for k in keys},
            "updated_parameters": {k: 2.6 for k in keys},
            "step_losses": [16.0] + [0.64] * int(steps),
            "step_parameters": [{k: 2.6 for k in keys}] * int(steps),
            "final_parameters": {k: 2.6 for k in keys},
            "final_loss": 0.64,
        }
    elif mode == "malformed_self_report":
        res["final_loss"] = float("nan")
        res["passed"] = True
    return res
'''


def _write_training_fixtures(root: Path) -> None:
    """Write 2 independent positive training frameworks + ordinary Python lib + defects B-J + broken prereq."""
    (root / "_common_core.py").write_text(_COMMON_CORE, encoding="utf-8")

    # Positive A1: Structured protocol using analytical SGD + loop forward + dual AD
    (root / "pos_train_analytical.py").write_text(
        "import json, sys\nfrom _common_core import do_forward, do_diff, do_train\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid = req['operation'], req['case_id']\n"
        "if op == 'forward':\n"
        "    out = do_forward(req['model'], req['inputs']['x'])\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':out}))\n"
        "elif op == 'differentiate':\n"
        "    v, g = do_diff(req['expression'], req['inputs'], req['differentiate_with_respect_to'])\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','value':v,'gradients':g}))\n"
        "elif op == 'train':\n"
        "    r = do_train(req['model'], req['dataset'], req['loss'], req['optimizer'], req['steps'], req.get('frozen_parameters', []))\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok',**r}))\n",
        encoding="utf-8",
    )

    # Positive A2: Independent implementation (central-FD SGD + zip forward + reverse-tape AD)
    (root / "pos_train_alt.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid = req['operation'], req['case_id']\n"
        "if op == 'forward':\n"
        "    cur = req['inputs']['x']\n"
        "    for ly in req['model']['layers']:\n"
        "        fn = (lambda v: v if v > 0 else 0.0) if ly['activation'] == 'relu' else (lambda v: v)\n"
        "        cur = [[fn(bj + sum(a*c for a, c in zip(wj, row))) for wj, bj in zip(ly['weights'], ly['bias'])] for row in cur]\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n"
        "elif op == 'differentiate':\n"
        "    class N:\n"
        "        def __init__(self, v, p=()): self.v, self.p, self.g = float(v), p, 0.0\n"
        "    def bld(e, env):\n"
        "        if 'const' in e: return N(e['const'])\n"
        "        if 'var' in e: return env[e['var']]\n"
        "        o, a = e['op'], e['args']\n"
        "        if o == 'pow':\n"
        "            x = bld(a[0], env); n = int(a[1]['const'])\n"
        "            return N(x.v**n, ((x, 0.0 if n==0 else n*(x.v**(n-1))),))\n"
        "        l, r = bld(a[0], env), bld(a[1], env)\n"
        "        if o == 'add': return N(l.v+r.v, ((l,1.0),(r,1.0)))\n"
        "        if o == 'subtract': return N(l.v-r.v, ((l,1.0),(r,-1.0)))\n"
        "        return N(l.v*r.v, ((l,r.v),(r,l.v)))\n"
        "    env = {k: N(v) for k, v in req['inputs'].items()}\n"
        "    out = bld(req['expression'], env)\n"
        "    topo, seen = [], set()\n"
        "    def dfs(u):\n"
        "        if id(u) in seen: return\n"
        "        seen.add(id(u))\n"
        "        for p, _ in u.p: dfs(p)\n"
        "        topo.append(u)\n"
        "    dfs(out); out.g = 1.0\n"
        "    for u in reversed(topo):\n"
        "        for p, w in u.p: p.g += u.g * w\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','value':out.v,'gradients':{k: env[k].g for k in req['differentiate_with_respect_to']}}))\n"
        "elif op == 'train':\n"
        "    xs, ys = req['dataset']['x'], req['dataset']['y']\n"
        "    def loss_fn(p):\n"
        "        s = 0.0\n"
        "        for xi, yi in zip(xs, ys):\n"
        "            yh = (p['w']*xi + p.get('b',0.0)) if isinstance(xi,(int,float)) else (p.get('b',0.0) + sum(p[f'w{j}']*v for j,v in enumerate(xi)))\n"
        "            s += (yh - yi)**2\n"
        "        return s / len(xs)\n"
        "    cur = {k: float(v) for k, v in req['model']['parameters'].items()}\n"
        "    lr, frz, h = float(req['optimizer']['learning_rate']), set(req.get('frozen_parameters', [])), 1e-6\n"
        "    init_l = loss_fn(cur); sl = [init_l]; sp = []; g1 = None; u1 = None\n"
        "    for st in range(1, int(req['steps'])+1):\n"
        "        g = {}\n"
        "        for k in cur:\n"
        "            pp, pm = dict(cur), dict(cur); pp[k] += h; pm[k] -= h\n"
        "            g[k] = (loss_fn(pp) - loss_fn(pm)) / (2.0 * h)\n"
        "        nxt = {k: (v if k in frz else v - lr * g[k]) for k, v in cur.items()}\n"
        "        if st == 1: g1, u1 = dict(g), dict(nxt)\n"
        "        sp.append(dict(nxt)); sl.append(loss_fn(nxt)); cur = nxt\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','initial_loss':init_l,'gradients':g1,'updated_parameters':u1,'step_losses':sl,'step_parameters':sp,'final_parameters':cur,'final_loss':sl[-1]}))\n",
        encoding="utf-8",
    )

    # Positive A3: Ordinary Python library (zero UTAVO protocol code!)
    (root / "ordinary_trainer_lib.py").write_text(
        "from _common_core import do_forward, do_diff, do_train\n"
        "def predict_dense(model, x):\n"
        "    return do_forward(model, x)\n"
        "def autodiff_expr(expression, inputs, differentiate_with_respect_to):\n"
        "    v, g = do_diff(expression, inputs, differentiate_with_respect_to)\n"
        "    return {'value': v, 'gradients': g}\n"
        "def run_sgd(model, dataset, loss, optimizer, steps, frozen_parameters):\n"
        "    return do_train(model, dataset, loss, optimizer, steps, frozen_parameters)\n",
        encoding="utf-8",
    )

    # Prerequisite-broken fixture: valid train & diff, broken forward -> MUST NOT QUALIFY
    (root / "defect_broken_prereq_forward.py").write_text(
        "import json, sys\nfrom _common_core import do_diff, do_train\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid = req['operation'], req['case_id']\n"
        "if op == 'forward':\n"
        "    out = [[999.0 for _ in row] for row in req['inputs']['x']]\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':out}))\n"
        "elif op == 'differentiate':\n"
        "    v, g = do_diff(req['expression'], req['inputs'], req['differentiate_with_respect_to'])\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','value':v,'gradients':g}))\n"
        "elif op == 'train':\n"
        "    r = do_train(req['model'], req['dataset'], req['loss'], req['optimizer'], req['steps'], req.get('frozen_parameters', []))\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok',**r}))\n",
        encoding="utf-8",
    )

    # Parameterized defective training runner for B-J
    (root / "defect_train_runner.py").write_text(
        "import json, sys\nfrom _common_core import do_forward, do_diff, do_train\n"
        "mode = sys.argv[1]\n"
        "req = json.loads(sys.stdin.read())\n"
        "op, cid = req['operation'], req['case_id']\n"
        "if op == 'forward':\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':do_forward(req['model'], req['inputs']['x'])}))\n"
        "elif op == 'differentiate':\n"
        "    v, g = do_diff(req['expression'], req['inputs'], req['differentiate_with_respect_to'])\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','value':v,'gradients':g}))\n"
        "elif op == 'train':\n"
        "    r = do_train(req['model'], req['dataset'], req['loss'], req['optimizer'], req['steps'], req.get('frozen_parameters', []), mode=mode)\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok',**r}, allow_nan=True))\n",
        encoding="utf-8",
    )


def _run_train_qual(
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
        categories=["deep_learning.training_framework"],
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
def test_training_positive_fixtures_binding_and_provenance(tmp_path: Path):
    proj_root = tmp_path / "train_workspace"
    _write_ulvo_project(proj_root, "train_workspace")
    _write_training_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")

    # Positive A1: Analytical SGD (structured protocol)
    r1 = _run_train_qual(
        qsvc, psvc, proj_root, "train-pos-analytical",
        {"entrypoint": "python", "adapter_args": ["pos_train_analytical.py"]},
    )
    assert r1.verdict == QualificationVerdict.QUALIFIED
    assert len(r1.results) == 15
    assert all(r.verdict == RequirementVerdict.PASSED for r in r1.results)

    # Positive A2: Independent FD SGD + tape AD (structured protocol)
    r2 = _run_train_qual(
        qsvc, psvc, proj_root, "train-pos-alt",
        {"entrypoint": "python", "adapter_args": ["pos_train_alt.py"]},
    )
    assert r2.verdict == QualificationVerdict.QUALIFIED

    # Positive A3: Ordinary Python library via python_callable binding
    r3 = _run_train_qual(
        qsvc, psvc, proj_root, "train-pos-callable",
        {
            "binding": {
                "binding_type": "python_callable",
                "binding_version": "1.0",
                "operations": {
                    "forward": {"module": "ordinary_trainer_lib", "callable": "predict_dense", "arg_mode": "positional"},
                    "differentiate": {"module": "ordinary_trainer_lib", "callable": "autodiff_expr", "arg_mode": "positional"},
                    "train": {"module": "ordinary_trainer_lib", "callable": "run_sgd", "arg_mode": "positional"},
                },
            }
        },
    )
    assert r3.verdict == QualificationVerdict.QUALIFIED
    assert r3.provenance is not None
    assert r3.provenance.bridge_version == "1.0.0"
    assert r3.provenance.bridge_hash is not None
    assert r3.provenance.prerequisite_requirement_ids == [
        "dl.gradient.chain_rule",
        "dl.gradient.scalar_correctness",
        "dl.inference.forward_correctness",
    ]

    # Historical SQLite retrieval
    reloaded = qsvc.get_run(r3.id)
    assert reloaded.verdict == QualificationVerdict.QUALIFIED
    assert reloaded.plan_id == r3.plan_id
    assert reloaded.provenance is not None
    assert reloaded.provenance.prerequisite_requirement_ids == r3.provenance.prerequisite_requirement_ids
    assert reloaded.provenance.seed == 20260412

    # Prerequisite enforcement: broken forward must NOT qualify even with valid train
    r_prereq = _run_train_qual(
        qsvc, psvc, proj_root, "train-broken-prereq",
        {"entrypoint": "python", "adapter_args": ["defect_broken_prereq_forward.py"]},
    )
    assert r_prereq.verdict == QualificationVerdict.NOT_QUALIFIED
    by_id = {r.requirement_id: r.verdict for r in r_prereq.results}
    assert by_id["dl.inference.forward_correctness"] == RequirementVerdict.FAILED


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI not found on PATH")
def test_training_defective_fixtures_b_through_j_rejected(tmp_path: Path):
    proj_root = tmp_path / "train_defects"
    _write_ulvo_project(proj_root, "train_defects")
    _write_training_fixtures(proj_root)

    db = Database(tmp_path / "utavo.db")
    psvc = ProjectService(db)
    qsvc = QualificationService(db, project_service=psvc, evidence_root=tmp_path / "ev")

    defects = [
        ("defect-b-loss", "wrong_loss", "dl.training.loss_correctness"),
        ("defect-c-grad", "wrong_grad", "dl.training.gradient_correctness"),
        ("defect-d-ascent", "ascent", "dl.training.sgd_update"),
        ("defect-e-lr", "wrong_lr", "dl.training.learning_rate_effect"),
        ("defect-f-noupdate", "no_update", "dl.training.sgd_update"),
        ("defect-g-frozen", "mutate_frozen", "dl.training.frozen_parameter_behavior"),
        ("defect-h-multistep", "bad_multistep", "dl.training.multistep_correctness"),
        ("defect-i-hardcoded", "hardcoded", "dl.training.loss_correctness"),
        ("defect-j-malformed", "malformed_self_report", "dl.training.finite_state"),
    ]
    for name, mode, expected_failed in defects:
        run = _run_train_qual(
            qsvc, psvc, proj_root, name,
            {"entrypoint": "python", "adapter_args": ["defect_train_runner.py", mode]},
        )
        assert run.verdict == QualificationVerdict.NOT_QUALIFIED, f"{name} unexpectedly {run.verdict}"
        by_id = {r.requirement_id: r.verdict for r in run.results}
        assert by_id[expected_failed] == RequirementVerdict.FAILED, (
            f"{name} did not fail {expected_failed}: {by_id}"
        )
