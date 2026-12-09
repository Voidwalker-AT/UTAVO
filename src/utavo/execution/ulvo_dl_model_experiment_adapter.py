"""Reusable ULVO-native qualification adapter for real-world deep learning model & experiment projects.

Executes runtime, framework, and checkpoint probes read-only in a SINGLE bounded invocation
inside the project's canonical ULVO-managed environment (minimizing ephemeral env churn for
large GPU/PyTorch stacks) while delegating all acceptance verdicts to centrally controlled
evaluators in `dl_model_experiment_reference.py`.
"""

from __future__ import annotations

import ast
import json
import math
import os
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from ..models.policy import ExecutionPolicy
from ..models.qualification import (
    ProductClassification,
    QualificationPlan,
    QualificationProvenance,
    QualificationRun,
    QualificationVerdict,
    RequirementResult,
    RequirementVerdict,
)
from ..models.testing import RuntimeIdentity
from .constants import DEFAULT_SEED, PROTOCOL_VERSION
from .dl_model_experiment_reference import evaluate_dl_model_experiment_observations
from .process_control import run_bounded_command
from .qualification_evaluator import aggregate_qualification_verdict
from .ulvo_runner import capture_source_identity

_SKIP_DIRS = frozenset(
    {".venv", "venv", "__pycache__", ".git", ".pytest_cache", "node_modules", ".mypy_cache", ".ruff_cache"}
)
_CKPT_EXTS = frozenset({".pt", ".pth", ".ckpt", ".npz", ".onnx", ".safetensors"})
_MANIFEST_NAMES = ("requirements.txt", "requirements.lock", "pyproject.toml", "environment.yml")

_SEED_CALL_NAMES = frozenset({
    "manual_seed", "manual_seed_all", "seed_everything", "set_seed",
    "use_deterministic_algorithms", "seed",
})
_OPTIM_OR_LOSS_NAMES = frozenset({
    "CrossEntropyLoss", "MSELoss", "BCEWithLogitsLoss", "BCELoss",
    "L1Loss", "NLLLoss", "SmoothL1Loss", "HuberLoss", "KLDivLoss",
    "Adam", "AdamW", "SGD", "RMSprop", "Adagrad", "LBFGS",
})
_SPLIT_CALL_NAMES = frozenset({
    "train_test_split", "random_split", "StratifiedKFold", "GroupKFold",
    "KFold", "StratifiedShuffleSplit", "Subset",
})
_LEAKAGE_IDENT_TOKENS = ("leakage", "duplicate_audit", "audit_duplicates", "split_isolation", "no_overlap")


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


class _DlAstSignalVisitor(ast.NodeVisitor):
    """AST-only structural detector (ignores comments and docstrings)."""

    def __init__(self) -> None:
        self.seed_signals: set[str] = set()
        self.training_signals: set[str] = set()
        self.leakage_signals: set[str] = set()
        self.device_signals: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name.startswith("torch.optim"):
                self.training_signals.add("torch_optim")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod.startswith("torch.optim"):
            self.training_signals.add("torch_optim")
        for alias in node.names:
            if alias.name in _SPLIT_CALL_NAMES:
                self.leakage_signals.add("train_test_split")
            if alias.name in _OPTIM_OR_LOSS_NAMES:
                self.training_signals.add("loss_or_optim")
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        lname = node.name.lower()
        if any(tok in lname for tok in _LEAKAGE_IDENT_TOKENS):
            self.leakage_signals.add("leakage_guard_fn")
        if "seed" in lname and ("set" in lname or "fix" in lname or "init" in lname or "reproduc" in lname):
            self.seed_signals.add("seed_helper_fn")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            dname = _dotted_name(tgt)
            if dname in ("SEED", "RANDOM_SEED", "DEFAULT_SEED"):
                self.seed_signals.add("seed_constant")
            if dname.endswith(".deterministic") or dname == "deterministic":
                self.seed_signals.add("cudnn_deterministic")
            if dname == "loss" or dname.endswith("_loss"):
                self.training_signals.add("loss_assign")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dname = _dotted_name(node.func)
        leaf = dname.rsplit(".", 1)[-1] if dname else ""

        # Seed / determinism controls
        if leaf in _SEED_CALL_NAMES:
            if leaf != "seed" or dname in ("random.seed", "np.random.seed", "numpy.random.seed", "rng.seed"):
                self.seed_signals.add(leaf)
        for kw in node.keywords:
            if kw.arg == "random_state":
                self.seed_signals.add("random_state_kw")
            elif kw.arg == "map_location":
                self.device_signals.add("map_location")

        # Training pipeline constructs
        if leaf == "backward":
            self.training_signals.add("backward")
        elif leaf == "step":
            self.training_signals.add("optimizer_step")
        elif leaf == "zero_grad":
            self.training_signals.add("zero_grad")
        elif leaf == "fit":
            self.training_signals.add("model_fit")
        elif leaf in _OPTIM_OR_LOSS_NAMES or dname.startswith("torch.optim.") or dname.startswith("optim."):
            self.training_signals.add("loss_or_optim")

        # Data-leakage / split isolation constructs
        if leaf in _SPLIT_CALL_NAMES:
            self.leakage_signals.add("train_test_split")
        elif leaf in ("isdisjoint", "intersection"):
            self.leakage_signals.add("disjoint_check")
        elif any(tok in leaf.lower() for tok in _LEAKAGE_IDENT_TOKENS):
            self.leakage_signals.add("leakage_guard_call")

        # Device portability constructs
        if dname.endswith("cuda.is_available") or dname.endswith("mps.is_available"):
            self.device_signals.add("accelerator_availability_check")
        elif dname.endswith("torch.device") or dname == "device":
            self.device_signals.add("torch_device")
        elif leaf == "to" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value.startswith(("cpu", "cuda", "mps")):
                self.device_signals.add("explicit_device_transfer")
            elif isinstance(arg0, ast.Name) and "device" in arg0.id.lower():
                self.device_signals.add("explicit_device_transfer")

        self.generic_visit(node)

_COMBINED_PROBE_CODE = """
import json, pathlib, sys
ckpt_paths = json.loads(sys.argv[1]) if len(sys.argv) > 1 else []
res = {
    "ok": False,
    "python": sys.version.split()[0],
    "frameworks_verified": [],
    "checks": {},
    "checkpoints": {"checked": [], "failures": []},
}
torch = None
np = None
try:
    try:
        import torch as _torch
        torch = _torch
        x = torch.tensor([1.0, 2.0, 3.0], requires_grad=True)
        y = (x * x + 2.0 * x).sum()
        y.backward()
        grad_ok = torch.isfinite(x.grad).all().item() and abs(float(x.grad[0]) - 4.0) < 1e-5
        res["frameworks_verified"].append(f"torch=={torch.__version__}")
        res["checks"]["torch_autograd"] = {"finite": bool(grad_ok), "cuda_available": bool(torch.cuda.is_available())}
        if not grad_ok:
            res["error"] = "torch autograd sanity check failed"
    except ImportError:
        pass
    try:
        import numpy as _np
        np = _np
        a = np.array([[1.0, 2.0], [3.0, 4.0]], dtype=np.float64)
        b = a @ a.T
        np_ok = bool(np.isfinite(b).all()) and abs(float(b[0, 0]) - 5.0) < 1e-9
        res["frameworks_verified"].append(f"numpy=={np.__version__}")
        res["checks"]["numpy_matmul"] = {"finite": np_ok}
        if not np_ok:
            res["error"] = "numpy matmul sanity check failed"
    except ImportError:
        pass
    try:
        import PIL
        res["frameworks_verified"].append(f"PIL=={getattr(PIL, '__version__', 'installed')}")
    except ImportError:
        pass
    res["ok"] = len(res["frameworks_verified"]) > 0 and "error" not in res
    if not res["frameworks_verified"] and "error" not in res:
        res["error"] = "No recognized ML/DL framework importable"

    def _check_torch_obj(obj):
        if torch is not None and isinstance(obj, torch.Tensor):
            if obj.numel() == 0:
                return True, 0
            if obj.is_floating_point() or obj.is_complex():
                return bool(torch.isfinite(obj).all().item()), int(obj.numel())
            return True, int(obj.numel())
        if isinstance(obj, dict):
            total = 0
            for v in obj.values():
                ok, n = _check_torch_obj(v)
                total += n
                if not ok:
                    return False, total
            return True, total
        if isinstance(obj, (list, tuple)):
            total = 0
            for v in obj:
                ok, n = _check_torch_obj(v)
                total += n
                if not ok:
                    return False, total
            return True, total
        return True, 0

    for p_str in ckpt_paths:
        p = pathlib.Path(p_str)
        if not p.is_file() or p.stat().st_size == 0:
            res["checkpoints"]["failures"].append(f"{p.name}: missing or empty checkpoint file")
            continue
        ext = p.suffix.lower()
        try:
            if ext in (".pt", ".pth", ".ckpt"):
                if torch is None:
                    res["checkpoints"]["failures"].append(f"{p.name}: torch not available in ULVO runtime")
                    continue
                obj = torch.load(str(p), map_location="cpu", weights_only=False)
                ok, params = _check_torch_obj(obj)
                if not ok:
                    res["checkpoints"]["failures"].append(f"{p.name}: contains NaN or Inf tensor values")
                else:
                    res["checkpoints"]["checked"].append({"file": p.name, "size_bytes": p.stat().st_size, "params_checked": params})
            elif ext == ".npz":
                if np is None:
                    res["checkpoints"]["failures"].append(f"{p.name}: numpy not available in ULVO runtime")
                    continue
                data = np.load(str(p), allow_pickle=False)
                bad = False
                total = 0
                for k in data.files:
                    arr = data[k]
                    total += int(arr.size)
                    if np.issubdtype(arr.dtype, np.floating) and not bool(np.isfinite(arr).all()):
                        bad = True
                        break
                if bad:
                    res["checkpoints"]["failures"].append(f"{p.name}: contains NaN or Inf array values")
                else:
                    res["checkpoints"]["checked"].append({"file": p.name, "size_bytes": p.stat().st_size, "params_checked": total})
            else:
                hdr = p.read_bytes()[:64]
                if len(hdr) < 8:
                    res["checkpoints"]["failures"].append(f"{p.name}: truncated binary artifact")
                else:
                    res["checkpoints"]["checked"].append({"file": p.name, "size_bytes": p.stat().st_size})
        except Exception as e:
            res["checkpoints"]["failures"].append(f"{p.name}: load/parse error: {type(e).__name__}: {e}")
    binding_spec = json.loads(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else None
    if isinstance(binding_spec, dict) and binding_spec.get("module_path") and binding_spec.get("factory_callable"):
        behav = {"forward": None, "training_step": None, "checkpoint_roundtrip": None}
        res["behavioral"] = behav
        if torch is None:
            behav["error"] = "torch not available in ULVO runtime for behavioral model probe"
        else:
            import importlib, tempfile
            proj_root = binding_spec.get("project_root")
            if proj_root and proj_root not in sys.path:
                sys.path.insert(0, proj_root)
            try:
                mod = importlib.import_module(binding_spec["module_path"])
                factory = getattr(mod, binding_spec["factory_callable"])
                fkwargs = binding_spec.get("factory_kwargs") or {}
                torch.manual_seed(42)
                model = factory(**fkwargs)
                params = list(model.parameters())
                p_count = sum(int(p.numel()) for p in params)
                in_shape = binding_spec.get("input_shape") or [2, 8]
                in_dtype = str(binding_spec.get("input_dtype", "float32")).lower()
                torch.manual_seed(123)
                if in_dtype in ("int64", "long"):
                    vocab = int(binding_spec.get("vocab_size", 32))
                    x_in = torch.randint(0, vocab, tuple(in_shape), dtype=torch.long)
                else:
                    x_in = torch.randn(*in_shape, dtype=torch.float32)

                # Forward behavior check
                model.eval()
                with torch.no_grad():
                    out1 = model(x_in)
                    out2 = model(x_in)
                t1 = out1[0] if isinstance(out1, (tuple, list)) else out1
                t2 = out2[0] if isinstance(out2, (tuple, list)) else out2
                if not isinstance(t1, torch.Tensor):
                    behav["forward"] = {"ok": False, "error": f"Model output is not a Tensor ({type(t1).__name__})"}
                else:
                    out_shape = list(t1.shape)
                    finite_ok = bool(torch.isfinite(t1).all().item())
                    exp_shape = binding_spec.get("expected_output_shape")
                    shape_ok = (exp_shape is None) or (out_shape == list(exp_shape))
                    rep_diff = float((t1.float() - t2.float()).abs().max().item()) if finite_ok else float("inf")
                    rep_ok = rep_diff < 1e-5
                    if p_count <= 0:
                        behav["forward"] = {"ok": False, "error": "Model registers zero parameters"}
                    elif not finite_ok:
                        behav["forward"] = {"ok": False, "error": "Model forward output contains NaN or Inf", "output_shape": out_shape}
                    elif not shape_ok:
                        behav["forward"] = {"ok": False, "error": f"Output shape {out_shape} != expected {list(exp_shape)}", "output_shape": out_shape}
                    elif not rep_ok:
                        behav["forward"] = {"ok": False, "error": f"Eval mode non-repeatable (max_abs_diff={rep_diff})", "output_shape": out_shape}
                    else:
                        behav["forward"] = {
                            "ok": True,
                            "output_shape": out_shape,
                            "param_count": p_count,
                            "eval_repeatable": True,
                            "eval_max_abs_diff": rep_diff,
                        }

                # Training step behavior check
                if binding_spec.get("run_training_step"):
                    try:
                        model.train()
                        trainable = [p for p in model.parameters() if p.requires_grad]
                        if not trainable:
                            behav["training_step"] = {"ok": False, "error": "No trainable parameters (requires_grad=True)"}
                        else:
                            before = [p.detach().clone() for p in trainable]
                            opt = torch.optim.SGD(trainable, lr=1e-2)
                            opt.zero_grad()
                            out_t = model(x_in)
                            tt = out_t[0] if isinstance(out_t, (tuple, list)) else out_t
                            loss = tt.float().pow(2).mean()
                            if not bool(torch.isfinite(loss).all().item()):
                                behav["training_step"] = {"ok": False, "error": "Loss is NaN or Inf"}
                            elif not loss.requires_grad:
                                behav["training_step"] = {"ok": False, "error": "Detached loss: requires_grad is False"}
                            else:
                                loss.backward()
                                grads_ok = 0
                                bad_grad = False
                                for p in trainable:
                                    if p.grad is not None:
                                        if not bool(torch.isfinite(p.grad).all().item()):
                                            bad_grad = True
                                            break
                                        if float(p.grad.abs().max().item()) > 0.0:
                                            grads_ok += 1
                                if bad_grad:
                                    behav["training_step"] = {"ok": False, "error": "Non-finite (NaN/Inf) gradients detected"}
                                elif grads_ok == 0:
                                    behav["training_step"] = {"ok": False, "error": "All parameter gradients are None or zero (detached graph)"}
                                else:
                                    opt.step()
                                    max_delta = max(float((p.detach() - b).abs().max().item()) for p, b in zip(trainable, before))
                                    all_fin = all(bool(torch.isfinite(p.detach()).all().item()) for p in trainable)
                                    if not all_fin:
                                        behav["training_step"] = {"ok": False, "error": "Parameters became NaN/Inf after optimizer.step()"}
                                    elif max_delta <= 0.0:
                                        behav["training_step"] = {"ok": False, "error": "Optimizer step did not update any trainable parameter (delta=0)"}
                                    else:
                                        behav["training_step"] = {
                                            "ok": True,
                                            "grads_with_norm": grads_ok,
                                            "max_param_delta": max_delta,
                                        }
                    except Exception as te:
                        behav["training_step"] = {"ok": False, "error": f"{type(te).__name__}: {te}"}

                # Checkpoint round-trip behavior check
                if binding_spec.get("run_checkpoint_roundtrip"):
                    try:
                        model.eval()
                        with torch.no_grad():
                            ref_out = model(x_in)
                            ref_t = ref_out[0] if isinstance(ref_out, (tuple, list)) else ref_out
                        with tempfile.TemporaryDirectory() as td:
                            ck_p = pathlib.Path(td) / "rt.pt"
                            torch.save(model.state_dict(), str(ck_p))
                            torch.manual_seed(999)
                            model2 = factory(**fkwargs)
                            state = torch.load(str(ck_p), map_location="cpu", weights_only=True)
                            model2.load_state_dict(state)
                            model2.eval()
                            with torch.no_grad():
                                rel_out = model2(x_in)
                                rel_t = rel_out[0] if isinstance(rel_out, (tuple, list)) else rel_out
                            diff = float((ref_t.float() - rel_t.float()).abs().max().item())
                            if diff < 1e-5:
                                behav["checkpoint_roundtrip"] = {"ok": True, "max_abs_diff": diff}
                            else:
                                behav["checkpoint_roundtrip"] = {"ok": False, "error": f"Reloaded output diverged (max_abs_diff={diff})", "max_abs_diff": diff}
                    except Exception as ce:
                        behav["checkpoint_roundtrip"] = {"ok": False, "error": f"{type(ce).__name__}: {ce}"}
            except Exception as be:
                behav["error"] = f"{type(be).__name__}: {be}"
except Exception as e:
    res["error"] = f"{type(e).__name__}: {e}"
print(json.dumps(res))
"""


def _iter_project_files(root: Path) -> List[Path]:
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        base = Path(dirpath)
        for fn in filenames:
            out.append(base / fn)
    return out


def _scan_json_finite(obj: Any, path: str = "") -> Tuple[int, List[str]]:
    count = 0
    bad: List[str] = []
    if isinstance(obj, bool):
        return 0, []
    if isinstance(obj, (int, float)):
        count += 1
        if isinstance(obj, float) and not math.isfinite(obj):
            bad.append(f"{path}={obj}")
        return count, bad
    if isinstance(obj, dict):
        for k, v in obj.items():
            c, b = _scan_json_finite(v, f"{path}.{k}" if path else str(k))
            count += c
            bad.extend(b)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            c, b = _scan_json_finite(v, f"{path}[{i}]")
            count += c
            bad.extend(b)
    return count, bad


def _extract_last_json_object(text: str) -> Optional[Dict[str, Any]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


class UlvoDlModelExperimentAdapter:
    """Runs centralized L0-L3 qualification checks on real-world DL projects via ULVO."""

    def __init__(
        self,
        evidence_root: Path,
        ulvo_bin: Optional[str] = None,
        timeout_seconds: float = 120.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin
        self.timeout_seconds = timeout_seconds
        self.seed = seed

    def _run_ulvo_python(
        self,
        ulvo_exe: str,
        root_resolved: Path,
        code: str,
        extra_args: Optional[List[str]] = None,
    ) -> Any:
        cmd = [ulvo_exe, "run", "--", "python", "-c", code]
        if extra_args:
            cmd.extend(extra_args)
        pol = ExecutionPolicy(
            timeout_seconds=self.timeout_seconds,
            max_stdout_bytes=262_144,
            max_stderr_bytes=262_144,
            allowed_working_dir=str(root_resolved),
            enforce_process_tree_cleanup=True,
        )
        return run_bounded_command(cmd, cwd=root_resolved, policy=pol)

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
            adapter_name="ulvo_dl_model_experiment",
            protocol_version=PROTOCOL_VERSION,
            binding_summary={"execution_mode": "ulvo_canonical_readonly_single_probe"},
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
                notes="DL model experiment qualification blocked: explicit approval and exact plan_id required.",
            )

        ulvo_exe = self.ulvo_bin or os.environ.get("UTAVO_CANDIDATE_ULVO") or shutil.which("ulvo")
        if not ulvo_exe:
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
                notes="ULVO executable not found on PATH or via ulvo_bin.",
            )

        all_files = _iter_project_files(root_resolved) if root_resolved.is_dir() else []
        py_files = [f for f in all_files if f.suffix.lower() == ".py"]
        ckpt_files = [f for f in all_files if f.suffix.lower() in _CKPT_EXTS]

        syntax_errors: List[str] = []
        seed_files: List[str] = []
        training_files: List[str] = []
        training_signals: set[str] = set()
        leakage_files: List[str] = []
        leakage_signals: set[str] = set()
        device_files: List[str] = []
        device_signals: set[str] = set()
        verify_eps: List[str] = []

        for pf in py_files:
            rel = str(pf.relative_to(root_resolved))
            lname = pf.name.lower()
            if lname in ("verify.py", "verify_ulvo.py") or lname.startswith("verify_") or lname.startswith("validate_") or lname.startswith("test_") or "tests" in pf.parts:
                verify_eps.append(rel)
            try:
                txt = pf.read_text(encoding="utf-8-sig", errors="replace")
                tree = ast.parse(txt, filename=rel)
            except SyntaxError as se:
                syntax_errors.append(f"{rel}:{se.lineno}: {se.msg}")
                continue
            except Exception as exc:
                syntax_errors.append(f"{rel}: {exc}")
                continue

            visitor = _DlAstSignalVisitor()
            visitor.visit(tree)
            if visitor.seed_signals:
                seed_files.append(rel)
            if visitor.training_signals:
                training_files.append(rel)
                training_signals.update(visitor.training_signals)
            if visitor.leakage_signals:
                leakage_files.append(rel)
                leakage_signals.update(visitor.leakage_signals)
            if visitor.device_signals:
                device_files.append(rel)
                device_signals.update(visitor.device_signals)

        manifests_found: List[str] = []
        manifest_errors: List[str] = []
        for mn in _MANIFEST_NAMES:
            mp = root_resolved / mn
            if mp.is_file():
                manifests_found.append(mn)
                if mn.endswith(".toml"):
                    try:
                        import tomllib
                        tomllib.loads(mp.read_text(encoding="utf-8-sig"))
                    except Exception as e:
                        manifest_errors.append(f"{mn}: {e}")
        ulvo_mf = root_resolved / ".ulvo" / "manifest.toml"
        if ulvo_mf.is_file():
            manifests_found.append(".ulvo/manifest.toml")
            try:
                import tomllib
                tomllib.loads(ulvo_mf.read_text(encoding="utf-8-sig"))
            except Exception as e:
                manifest_errors.append(f".ulvo/manifest.toml: {e}")

        metric_files_checked: List[str] = []
        corrupt_metric_files: List[str] = []
        non_finite_entries: List[str] = []
        numeric_values_checked = 0
        for f in all_files:
            if f.suffix.lower() == ".json":
                lname = f.name.lower()
                rel = str(f.relative_to(root_resolved))
                if any(k in lname for k in ("metric", "result", "summary", "eval", "report", "audit", "history", "benchmark")):
                    metric_files_checked.append(rel)
                    try:
                        raw = f.read_text(encoding="utf-8-sig")
                        parsed = json.loads(raw)
                        c, bad = _scan_json_finite(parsed, rel)
                        numeric_values_checked += c
                        non_finite_entries.extend(bad)
                    except Exception as e:
                        corrupt_metric_files.append(f"{rel}: {e}")

        needs_ckpt = any(r.check_kind == "dl.capability.checkpoint_integrity" for r in plan.applicable_requirements)
        sample_ckpts = sorted(ckpt_files, key=lambda p: p.stat().st_size)[:4] if (needs_ckpt and ckpt_files) else []

        needs_fwd = any(r.check_kind == "dl.capability.model_forward_behavior" for r in plan.applicable_requirements)
        needs_trn = any(r.check_kind == "dl.capability.training_step_behavior" for r in plan.applicable_requirements)
        needs_rt = any(r.check_kind == "dl.capability.checkpoint_roundtrip_behavior" for r in plan.applicable_requirements)
        raw_binding = (classification.contract or {}).get("dl_model_binding")
        binding_payload = None
        if isinstance(raw_binding, dict) and (needs_fwd or needs_trn or needs_rt):
            binding_payload = {
                **raw_binding,
                "project_root": str(root_resolved),
                "run_training_step": bool(needs_trn or raw_binding.get("run_training_step")),
                "run_checkpoint_roundtrip": bool(needs_rt or raw_binding.get("run_checkpoint_roundtrip")),
            }

        # Single bounded ULVO invocation for runtime + framework + checkpoint + behavioral model verification
        probe_res = self._run_ulvo_python(
            ulvo_exe,
            root_resolved,
            _COMBINED_PROBE_CODE,
            extra_args=([json.dumps([str(p) for p in sample_ckpts])] + ([json.dumps(binding_payload)] if binding_payload else [])),
        )
        probe_json = _extract_last_json_object(probe_res.stdout or "")
        (ev_dir / "combined_probe.stdout.txt").write_text(probe_res.stdout or "", encoding="utf-8")
        (ev_dir / "combined_probe.stderr.txt").write_text(probe_res.stderr or "", encoding="utf-8")

        runtime_id = RuntimeIdentity(
            orchestrator="ulvo",
            ulvo_executable=str(ulvo_exe),
            python_version=(probe_json or {}).get("python") if isinstance(probe_json, dict) else None,
        )

        results: List[RequirementResult] = []
        for req in plan.applicable_requirements:
            ck = req.check_kind
            r_t0 = time.monotonic()

            if ck == "ulvo_runtime_resolvable" or req.requirement_id == "universal.ulvo_runtime_resolvable":
                ok = probe_res.exit_code == 0 and not probe_res.timed_out
                verdict = RequirementVerdict.PASSED if ok else RequirementVerdict.FAILED
                msg = (
                    f"ULVO resolved and executed canonical project runtime cleanly (python={(probe_json or {}).get('python')})."
                    if ok
                    else f"ULVO runtime resolution failed (exit_code={probe_res.exit_code}, timed_out={probe_res.timed_out}): {(probe_res.stderr or '')[:200]}"
                )
                details = {"verification_mode": "runtime_behavioral_ulvo", "ulvo_executable": str(ulvo_exe), "exit_code": probe_res.exit_code, "timed_out": probe_res.timed_out}
            elif ck == "project_root_valid" or req.requirement_id == "deep_learning.project_root_valid":
                ok = root_resolved.is_dir() and len(py_files) > 0
                verdict = RequirementVerdict.PASSED if ok else RequirementVerdict.FAILED
                msg = (
                    f"Deep learning project root is valid with {len(py_files)} Python file(s)."
                    if ok
                    else "Project root does not exist or contains no Python files."
                )
                details = {"verification_mode": "static_filesystem_inspection", "project_root": str(root_resolved), "python_files": len(py_files)}
            else:
                if ck == "dl.model.dependency_manifest_valid":
                    obs = {"manifests_found": manifests_found, "parse_errors": manifest_errors}
                elif ck == "dl.model.source_syntax_integrity":
                    obs = {"python_files_scanned": len(py_files), "syntax_errors": syntax_errors}
                elif ck == "dl.model.framework_runtime_probe":
                    obs = {
                        "exit_code": probe_res.exit_code,
                        "probe_timed_out": probe_res.timed_out,
                        "probe_json": probe_json,
                        "stderr_excerpt": (probe_res.stderr or "")[:400],
                    }
                elif ck == "dl.model.reproducibility_controls":
                    obs = {"seed_control_files": seed_files}
                elif ck == "dl.model.finite_artifact_metrics":
                    obs = {
                        "metric_files_checked": metric_files_checked,
                        "corrupt_files": corrupt_metric_files,
                        "non_finite_entries": non_finite_entries,
                        "numeric_values_checked": numeric_values_checked,
                    }
                elif ck == "dl.capability.checkpoint_integrity":
                    obs = {
                        "checkpoints_found": [str(p.relative_to(root_resolved)) for p in ckpt_files],
                        "exit_code": probe_res.exit_code,
                        "checkpoint_probe_json": (probe_json or {}).get("checkpoints") if isinstance(probe_json, dict) else None,
                        "stderr_excerpt": (probe_res.stderr or "")[:400],
                    }
                elif ck == "dl.capability.training_pipeline_structure":
                    obs = {"training_files": training_files, "training_signals": sorted(training_signals)}
                elif ck == "dl.capability.data_leakage_guard":
                    obs = {"leakage_guard_files": leakage_files, "leakage_signals": sorted(leakage_signals)}
                elif ck == "dl.capability.device_portability":
                    obs = {"device_portability_files": device_files, "device_signals": sorted(device_signals)}
                elif ck == "dl.capability.verification_entrypoint_present":
                    obs = {"verification_entrypoints": verify_eps}
                elif ck in (
                    "dl.capability.model_forward_behavior",
                    "dl.capability.training_step_behavior",
                    "dl.capability.checkpoint_roundtrip_behavior",
                ):
                    obs = {
                        "binding_provided": binding_payload is not None,
                        "exit_code": probe_res.exit_code,
                        "behavioral_probe_json": (probe_json or {}).get("behavioral") if isinstance(probe_json, dict) else None,
                        "stderr_excerpt": (probe_res.stderr or "")[:400],
                    }
                else:
                    obs = {}

                verdict, msg, details = evaluate_dl_model_experiment_observations(ck, obs)

            results.append(
                RequirementResult(
                    requirement_id=req.requirement_id,
                    requirement_version=req.requirement_version,
                    level=req.level,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=ck,
                    verdict=verdict,
                    exit_code=probe_res.exit_code if ck in ("ulvo_runtime_resolvable", "dl.model.framework_runtime_probe", "dl.capability.checkpoint_integrity", "dl.capability.model_forward_behavior", "dl.capability.training_step_behavior", "dl.capability.checkpoint_roundtrip_behavior") else 0,
                    duration_ms=(time.monotonic() - r_t0) * 1000.0,
                    message=msg,
                    stdout_path=str(ev_dir / "combined_probe.stdout.txt") if ck in ("ulvo_runtime_resolvable", "dl.model.framework_runtime_probe", "dl.capability.checkpoint_integrity", "dl.capability.model_forward_behavior", "dl.capability.training_step_behavior", "dl.capability.checkpoint_roundtrip_behavior") else None,
                    stderr_path=str(ev_dir / "combined_probe.stderr.txt") if ck in ("ulvo_runtime_resolvable", "dl.model.framework_runtime_probe", "dl.capability.checkpoint_integrity", "dl.capability.model_forward_behavior", "dl.capability.training_step_behavior", "dl.capability.checkpoint_roundtrip_behavior") else None,
                    details=details,
                )
            )

        overall_verdict = aggregate_qualification_verdict(results, plan.conflicts)
        return QualificationRun(
            id=run_id,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            catalog_version=plan.catalog_version,
            catalog_hash=plan.catalog_hash,
            profile_ids=list(plan.resolved_profile_ids),
            verdict=overall_verdict,
            approved=approved,
            started_at=started_at,
            finished_at=datetime.now(),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            runtime=runtime_id,
            provenance=prov,
            results=results,
            evidence_dir=str(ev_dir),
            notes="Deep learning model & experiment qualification completed via canonical ULVO runtime.",
        )
