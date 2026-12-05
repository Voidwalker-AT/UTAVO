"""Integration tests for UTAVO Phase 3 centralized deep learning inference qualification via ULVO."""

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


def _write_inference_fixtures(root: Path) -> None:
    """Write 2 independent positive inference engines + 6 deliberately defective engines (A-F)."""
    # Positive 1: explicit nested-loop dense network
    (root / "pos_inf_loop.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, model, x = req['case_id'], req['model'], req['inputs']['x']\n"
        "def err(code, msg):\n"
        "    print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':code,'message':msg}}))\n"
        "    sys.exit(0)\n"
        "cur = x\n"
        "for layer in model['layers']:\n"
        "    w, b, act = layer['weights'], layer['bias'], layer['activation']\n"
        "    if len(b) != len(w): err('bias_mismatch', 'bias len != out_features')\n"
        "    if len(cur[0]) != len(w[0]): err('dim_mismatch', 'in_features mismatch')\n"
        "    nxt = []\n"
        "    for row in cur:\n"
        "        out_r = []\n"
        "        for j in range(len(w)):\n"
        "            v = b[j] + sum(w[j][k]*row[k] for k in range(len(w[0])))\n"
        "            if act == 'relu' and v < 0: v = 0.0\n"
        "            out_r.append(v)\n"
        "        nxt.append(out_r)\n"
        "    cur = nxt\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n",
        encoding="utf-8",
    )
    # Positive 2: independent dot-product / zip implementation
    (root / "pos_inf_zip.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, cur = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "def send(p): print(json.dumps({'protocol_version':'1.0','case_id':cid,**p}))\n"
        "for ly in layers:\n"
        "    w, b, act = ly['weights'], ly['bias'], ly['activation']\n"
        "    if len(b)!=len(w) or any(len(r)!=len(w[0]) for r in cur):\n"
        "        send({'status':'error','error':{'code':'shape_error','message':'invalid dims'}}); sys.exit(2)\n"
        "    fn = (lambda v: v if v > 0 else 0.0) if act == 'relu' else (lambda v: v)\n"
        "    cur = [[fn(bj + sum(a*c for a,c in zip(wj, row))) for wj, bj in zip(w, b)] for row in cur]\n"
        "send({'status':'ok','output':cur})\n",
        encoding="utf-8",
    )
    # Negative A: wrong weight orientation (uses W^T on square matrices / wrong dot)
    (root / "neg_a_orientation.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, cur = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "for ly in layers:\n"
        "    w, b, act = ly['weights'], ly['bias'], ly['activation']\n"
        "    if len(b)!=len(w) or len(cur[0])!=len(w[0]):\n"
        "        print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'dim','message':'bad'}})); sys.exit(0)\n"
        "    wt = [list(c) for c in zip(*w)] if len(w)==len(w[0]) else w\n"
        "    cur = [[max(0.0, b[j]+sum(wt[j][k]*r[k] for k in range(len(wt[0])))) if act=='relu' else (b[j]+sum(wt[j][k]*r[k] for k in range(len(wt[0])))) for j in range(len(wt))] for r in cur]\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n",
        encoding="utf-8",
    )
    # Negative B: omitted bias
    (root / "neg_b_no_bias.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, cur = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "for ly in layers:\n"
        "    w, b, act = ly['weights'], ly['bias'], ly['activation']\n"
        "    if len(b)!=len(w) or len(cur[0])!=len(w[0]):\n"
        "        print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'dim','message':'bad'}})); sys.exit(0)\n"
        "    cur = [[max(0.0, sum(w[j][k]*r[k] for k in range(len(w[0])))) if act=='relu' else sum(w[j][k]*r[k] for k in range(len(w[0]))) for j in range(len(w))] for r in cur]\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n",
        encoding="utf-8",
    )
    # Negative C: omitted ReLU activation
    (root / "neg_c_no_activation.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, cur = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "for ly in layers:\n"
        "    w, b = ly['weights'], ly['bias']\n"
        "    if len(b)!=len(w) or len(cur[0])!=len(w[0]):\n"
        "        print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'dim','message':'bad'}})); sys.exit(0)\n"
        "    cur = [[b[j]+sum(w[j][k]*r[k] for k in range(len(w[0]))) for j in range(len(w))] for r in cur]\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n",
        encoding="utf-8",
    )
    # Negative D: constant / hardcoded prediction
    (root / "neg_d_constant.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, x = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "out_dim = len(layers[-1]['weights'])\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':[[9.0]+[0.0]*(out_dim-1) for _ in x]}))\n",
        encoding="utf-8",
    )
    # Negative E: broken batch handling (repeats sample 0 for all batch rows)
    (root / "neg_e_bad_batch.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "cid, layers, cur = req['case_id'], req['model']['layers'], req['inputs']['x']\n"
        "batch_n = len(cur)\n"
        "cur = [cur[0]] * batch_n\n"
        "for ly in layers:\n"
        "    w, b, act = ly['weights'], ly['bias'], ly['activation']\n"
        "    if len(b)!=len(w) or len(cur[0])!=len(w[0]):\n"
        "        print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'error','error':{'code':'dim','message':'bad'}})); sys.exit(0)\n"
        "    cur = [[max(0.0, b[j]+sum(w[j][k]*r[k] for k in range(len(w[0])))) if act=='relu' else (b[j]+sum(w[j][k]*r[k] for k in range(len(w[0])))) for j in range(len(w))] for r in cur]\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':cid,'status':'ok','output':cur}))\n",
        encoding="utf-8",
    )
    # Negative F: self-reported passed=true without valid output
    (root / "neg_f_self_report.py").write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "print(json.dumps({'protocol_version':'1.0','case_id':req['case_id'],'status':'ok','passed':True}))\n",
        encoding="utf-8",
    )


@pytest.mark.skipif(shutil.which("ulvo") is None, reason="ULVO CLI required")
def test_dl_inference_positive_negative_fixtures_and_provenance(tmp_path: Path) -> None:
    db = Database(tmp_path / "inf_qual.db")
    proj_svc = ProjectService(db)
    qual_svc = QualificationService(db, project_service=proj_svc, evidence_root=tmp_path / "evidence")

    inf_dir = tmp_path / "inf_suite"
    _write_ulvo_project(inf_dir, "inf_suite")
    _write_inference_fixtures(inf_dir)
    proj = proj_svc.register(inf_dir, name="DenseInfEngine")

    def _run(module_name: str, seed: int = 20260412):
        qual_svc.classify_project(
            proj.id,
            domains=["deep_learning"],
            categories=["deep_learning.inference_engine"],
            contract={"entrypoint": f"python -m {module_name}"},
        )
        plan = qual_svc.resolve_plan(proj.id, seed=seed)
        return plan, qual_svc.execute_qualification(
            proj.id, approved=True, expected_plan_id=plan.plan_id, seed=seed
        )

    # 1. Positive Product 1 with custom seed bound into plan_id & provenance
    p1, r_pos1 = _run("pos_inf_loop", seed=777123)
    assert r_pos1.verdict == QualificationVerdict.QUALIFIED
    assert all(r.verdict == RequirementVerdict.PASSED for r in r_pos1.results)
    assert r_pos1.provenance is not None
    assert r_pos1.provenance.seed == 777123
    assert r_pos1.provenance.protocol_version == "1.0"

    # 2. Positive Product 2 (independent zip implementation, also uses exit code 2 on rejection!)
    _, r_pos2 = _run("pos_inf_zip")
    assert r_pos2.verdict == QualificationVerdict.QUALIFIED

    # 3. Negative A: wrong weight orientation
    _, r_a = _run("neg_a_orientation")
    assert r_a.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_a.results}["dl.inference.forward_correctness"] == RequirementVerdict.FAILED

    # 4. Negative B: omitted bias
    _, r_b = _run("neg_b_no_bias")
    assert r_b.verdict == QualificationVerdict.NOT_QUALIFIED
    b_map = {r.requirement_id: r.verdict for r in r_b.results}
    assert b_map["dl.inference.forward_correctness"] == RequirementVerdict.FAILED
    assert b_map["dl.inference.parameter_sensitivity"] == RequirementVerdict.FAILED

    # 5. Negative C: omitted ReLU activation
    _, r_c = _run("neg_c_no_activation")
    assert r_c.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_c.results}["dl.inference.activation_correctness"] == RequirementVerdict.FAILED

    # 6. Negative D: constant / hardcoded prediction
    _, r_d = _run("neg_d_constant")
    assert r_d.verdict == QualificationVerdict.NOT_QUALIFIED
    d_map = {r.requirement_id: r.verdict for r in r_d.results}
    assert d_map["dl.inference.input_sensitivity"] == RequirementVerdict.FAILED
    assert d_map["dl.inference.parameter_sensitivity"] == RequirementVerdict.FAILED

    # 7. Negative E: broken batch handling
    _, r_e = _run("neg_e_bad_batch")
    assert r_e.verdict == QualificationVerdict.NOT_QUALIFIED
    assert {r.requirement_id: r.verdict for r in r_e.results}["dl.inference.batch_consistency"] == RequirementVerdict.FAILED

    # 8. Negative F: self-reported passed=true without output
    _, r_f = _run("neg_f_self_report")
    assert r_f.verdict == QualificationVerdict.NOT_QUALIFIED

    # 9. Historical provenance of r_pos1 intact after all re-classifications
    reloaded = qual_svc.get_run(r_pos1.id)
    assert reloaded.plan_id == p1.plan_id
    assert reloaded.provenance is not None and reloaded.provenance.seed == 777123
    fwd = next(r for r in reloaded.results if r.requirement_id == "dl.inference.forward_correctness")
    assert fwd.details["cases"][0]["observed_output"] == [[9.0, 0.0]]
    assert fwd.details["cases"][0]["expected_output"] == [[9.0, 0.0]]
    db.close()
