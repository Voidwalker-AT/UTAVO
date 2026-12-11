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
from .dl_model_experiment_reference import (
    evaluate_dl_model_experiment_observations,
    validate_dl_model_binding,
)
from .ulvo_agent_client import FailureClassification, UlvoNativeAgentClient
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
    if isinstance(binding_spec, dict) and binding_spec.get("module_path") and (binding_spec.get("factory_callable") or binding_spec.get("model_class")):
        import importlib, tempfile, time as _time
        behav = {"forward": None, "training_step": None, "checkpoint_roundtrip": None, "timings_ms": {}}
        res["behavioral"] = behav
        if torch is None:
            behav["error"] = "torch not available in ULVO runtime for behavioral model probe"
        else:
            proj_root = binding_spec.get("project_root")
            if proj_root and proj_root not in sys.path:
                sys.path.insert(0, proj_root)

            def _make_tensor(spec, dev):
                shp = tuple(spec.get("shape") or [2, 8])
                dt = str(spec.get("dtype", "float32")).lower()
                if dt in ("int64", "long"):
                    return torch.randint(0, int(spec.get("vocab_size", 32)), shp, dtype=torch.long, device=dev)
                if dt == "int32":
                    return torch.randint(0, int(spec.get("vocab_size", 32)), shp, dtype=torch.int32, device=dev)
                if dt == "float64":
                    return torch.randn(*shp, dtype=torch.float64, device=dev)
                return torch.randn(*shp, dtype=torch.float32, device=dev)

            def _build_inputs(spec, dev):
                torch.manual_seed(123)
                ispec = spec.get("input_spec")
                if isinstance(ispec, dict) and "shape" in ispec:
                    return [_make_tensor(ispec, dev)], {}, int(ispec["shape"][0])
                if isinstance(ispec, list):
                    ts = [_make_tensor(s, dev) for s in ispec]
                    return ts, {}, int(ispec[0]["shape"][0])
                if isinstance(ispec, dict):
                    kw = {k: _make_tensor(v, dev) for k, v in ispec.items()}
                    first_b = int(next(iter(ispec.values()))["shape"][0])
                    return [], kw, first_b
                shp = spec.get("input_shape") or [2, 8]
                dt = str(spec.get("input_dtype", "float32")).lower()
                t = _make_tensor({"shape": shp, "dtype": dt, "vocab_size": spec.get("vocab_size", 32)}, dev)
                return [t], {}, int(shp[0])

            def _extract_out(out, spec):
                if isinstance(out, dict):
                    key = spec.get("output_key")
                    if key is not None and key in out:
                        return out[key]
                    for v in out.values():
                        if isinstance(v, torch.Tensor):
                            return v
                    return out
                if isinstance(out, (tuple, list)):
                    idx = int(spec.get("output_index", 0))
                    return out[idx] if 0 <= idx < len(out) else out[0]
                return out

            try:
                dev_req = str(binding_spec.get("device", "cpu")).lower()
                dev = torch.device("cuda" if (dev_req == "cuda" and torch.cuda.is_available()) else "cpu")
                t_i0 = _time.monotonic()
                mp = str(binding_spec["module_path"])
                import os as _os
                from pathlib import Path as _P
                mp_file = _P(mp)
                if not mp_file.is_absolute():
                    mp_file = _P(_os.getcwd()) / mp_file
                if mp.endswith(".py") or mp_file.exists():
                    _cwd_res = _P(_os.getcwd()).resolve()
                    _mp_res = mp_file.resolve()
                    if _cwd_res != _mp_res and _cwd_res not in _mp_res.parents:
                        raise ImportError(f"Target module origin outside project root: {_mp_res}")
                    import importlib.util as _ilu
                    _spec = _ilu.spec_from_file_location("_utavo_target_model", str(mp_file))
                    if _spec is None or _spec.loader is None:
                        raise ImportError(f"Cannot load module from path: {mp_file}")
                    mod = _ilu.module_from_spec(_spec)
                    _spec.loader.exec_module(mod)
                else:
                    mod = importlib.import_module(mp)
                behav["timings_ms"]["target_import"] = round((_time.monotonic() - t_i0) * 1000.0, 2)

                factory_name = binding_spec.get("factory_callable") or binding_spec.get("model_class")
                factory = getattr(mod, factory_name)
                fkwargs = binding_spec.get("factory_kwargs") or {}
                t_c0 = _time.monotonic()
                torch.manual_seed(42)
                model = factory(**fkwargs)
                if hasattr(model, "to"):
                    model = model.to(dev)
                behav["timings_ms"]["model_construction"] = round((_time.monotonic() - t_c0) * 1000.0, 2)

                params = list(model.parameters())
                p_count = sum(int(p.numel()) for p in params)
                in_args, in_kwargs, batch_sz = _build_inputs(binding_spec, dev)

                # Forward behavior check
                t_f0 = _time.monotonic()
                model.eval()
                with torch.no_grad():
                    out1 = model(*in_args, **in_kwargs)
                    out2 = model(*in_args, **in_kwargs)
                t1 = _extract_out(out1, binding_spec)
                t2 = _extract_out(out2, binding_spec)
                behav["timings_ms"]["forward"] = round((_time.monotonic() - t_f0) * 1000.0, 2)
                if not isinstance(t1, torch.Tensor):
                    behav["forward"] = {"output_is_tensor": False, "error": f"Model output is not a Tensor ({type(t1).__name__})"}
                else:
                    out_shape = list(t1.shape)
                    finite_ok = bool(torch.isfinite(t1).all().item())
                    exp_shape = binding_spec.get("expected_output_shape")
                    shape_ok = (exp_shape is None) or (out_shape == list(exp_shape))
                    batch_ok = (len(out_shape) > 0 and int(out_shape[0]) == batch_sz)
                    dev_ok = (t1.device.type == dev.type)
                    rep_diff = float((t1.float() - t2.float()).abs().max().item()) if finite_ok else float("inf")
                    rep_ok = rep_diff < 1e-5
                    # Category-contract numeric observations (softmax normalization, input sensitivity, modality count)
                    sm_err = None
                    if finite_ok and len(out_shape) == 2 and int(out_shape[1]) >= 2:
                        probs = torch.softmax(t1.float(), dim=-1)
                        sm_err = float((probs.sum(dim=-1) - 1.0).abs().max().item())
                    in_ndim = 0
                    in_mod_cnt = len(in_args) + len(in_kwargs)
                    first_in = in_args[0] if in_args else (next(iter(in_kwargs.values())) if in_kwargs else None)
                    if isinstance(first_in, torch.Tensor):
                        in_ndim = int(first_in.ndim)
                    var_diff = None
                    if finite_ok:
                        try:
                            torch.manual_seed(seed_val + 997)
                            alt_args, alt_kwargs = _build_inputs(in_spec, dev)
                            with torch.no_grad():
                                out_alt = model(*alt_args, **alt_kwargs)
                            t_alt = _extract_out(out_alt, binding_spec)
                            if isinstance(t_alt, torch.Tensor) and t_alt.shape == t1.shape and bool(torch.isfinite(t_alt).all().item()):
                                var_diff = float((t1.float() - t_alt.float()).abs().max().item())
                        except Exception:
                            var_diff = None
                    fwd_obs = {
                        "output_is_tensor": True,
                        "output_shape": out_shape,
                        "expected_output_shape": list(exp_shape) if exp_shape is not None else None,
                        "shape_matches_expected": bool(shape_ok),
                        "batch_dim_consistent": bool(batch_ok),
                        "device_consistent": bool(dev_ok),
                        "device": t1.device.type,
                        "output_finite": bool(finite_ok),
                        "param_count": p_count,
                        "eval_repeatable": bool(rep_ok),
                        "eval_max_abs_diff": rep_diff,
                        "softmax_sum_max_err": sm_err,
                        "input_ndim": in_ndim,
                        "input_modality_count": in_mod_cnt,
                        "input_variation_max_abs_diff": var_diff,
                    }
                    if p_count <= 0:
                        fwd_obs["error"] = "Model registers zero parameters"
                    elif not finite_ok:
                        fwd_obs["error"] = "Model forward output contains NaN or Inf"
                    elif not shape_ok:
                        fwd_obs["error"] = f"Output shape {out_shape} != expected {list(exp_shape)}"
                    elif not rep_ok:
                        fwd_obs["error"] = f"Eval mode non-repeatable (max_abs_diff={rep_diff})"
                    behav["forward"] = fwd_obs

                    # Object detector behavioral contract observations (V2)
                    if binding_spec.get("run_object_detector"):
                        try:
                            boxes_t = None
                            scores_t = None
                            if isinstance(out1, dict):
                                boxes_t = out1.get("boxes")
                                scores_t = out1.get("scores")
                            elif isinstance(out1, (tuple, list)) and len(out1) >= 2:
                                boxes_t = out1[0]
                                scores_t = out1[1]
                            else:
                                boxes_t = t1
                            if boxes_t is not None and isinstance(boxes_t, torch.Tensor):
                                b_fin = bool(torch.isfinite(boxes_t).all().item())
                                b_dim = int(boxes_t.shape[-1]) if boxes_t.ndim >= 1 else 0
                                valid_geom = True
                                if b_dim >= 4 and boxes_t.numel() > 0:
                                    b4 = boxes_t.reshape(-1, b_dim)[:, :4]
                                    valid_geom = bool(((b4[:, 2] >= b4[:, 0]) & (b4[:, 3] >= b4[:, 1])).all().item())
                                s_fin = True
                                s_bnd = True
                                if scores_t is not None and isinstance(scores_t, torch.Tensor):
                                    s_fin = bool(torch.isfinite(scores_t).all().item())
                                    s_bnd = bool(((scores_t >= 0.0) & (scores_t <= 1.0)).all().item())
                                behav["object_detector"] = {
                                    "boxes_finite": b_fin,
                                    "box_coord_dim": b_dim,
                                    "box_geometry_valid": valid_geom,
                                    "scores_finite": s_fin,
                                    "scores_in_valid_range": s_bnd,
                                    "input_ndim": in_ndim,
                                }
                            else:
                                behav["object_detector"] = {"error": "Object detector output did not contain a Tensor of bounding boxes."}
                        except Exception as det_exc:
                            behav["object_detector"] = {"error": f"{type(det_exc).__name__}: {det_exc}"}

                    # V3 Robustness perturbation observations (batch-1 vs batch-N, determinism, shape rejection, scale)
                    if binding_spec.get("run_robustness_v3"):
                        try:
                            b1_fin = True
                            ext_fin = True
                            mis_rej = True
                            if in_args and isinstance(in_args[0], torch.Tensor):
                                x0 = in_args[0]
                                with torch.no_grad():
                                    # 1. Batch-1 slice finiteness
                                    if x0.ndim >= 1 and x0.shape[0] >= 1:
                                        o_b1 = _extract_out(model(x0[:1], *in_args[1:], **in_kwargs), binding_spec)
                                        b1_fin = bool(torch.isfinite(o_b1).all().item())
                                    # 2. Extreme-scale input finiteness
                                    if x0.is_floating_point():
                                        o_ext = _extract_out(model(x0 * 1e3, *in_args[1:], **in_kwargs), binding_spec)
                                        ext_fin = bool(torch.isfinite(o_ext).all().item())
                                    # 3. Mismatched-shape rejection
                                    bad_shape = list(x0.shape)
                                    if len(bad_shape) >= 2:
                                        bad_shape[1] = bad_shape[1] + 7
                                    else:
                                        bad_shape[0] = bad_shape[0] + 7
                                    bad_x = torch.zeros(bad_shape, dtype=x0.dtype, device=x0.device)
                                    try:
                                        _bad_o = model(bad_x, *in_args[1:], **in_kwargs)
                                        mis_rej = False
                                    except Exception:
                                        mis_rej = True
                            behav["robustness_v3"] = {
                                "batch1_output_finite": bool(b1_fin),
                                "batchn_output_finite": bool(finite_ok),
                                "eval_deterministic_diff": float(rep_diff) if rep_diff is not None else 1.0,
                                "mismatched_shape_rejected": bool(mis_rej),
                                "extreme_scale_no_crash": bool(ext_fin),
                            }
                        except Exception as rob_exc:
                            behav["robustness_v3"] = {"error": f"{type(rob_exc).__name__}: {rob_exc}"}

                # Training step behavior check
                if binding_spec.get("run_training_step"):
                    t_t0 = _time.monotonic()
                    try:
                        model.train()
                        trainable = [p for p in model.parameters() if p.requires_grad]
                        frozen = [p for p in model.parameters() if not p.requires_grad]
                        if not trainable:
                            behav["training_step"] = {"trainable_param_count": 0, "error": "No trainable parameters (requires_grad=True)"}
                        else:
                            before_tr = [p.detach().clone() for p in trainable]
                            before_fr = [p.detach().clone() for p in frozen]
                            opt_cb = binding_spec.get("optimizer_callable")
                            if opt_cb:
                                opt = getattr(mod, opt_cb)(model)
                            else:
                                opt_name = str(binding_spec.get("optimizer", "sgd")).lower()
                                if opt_name == "adam":
                                    opt = torch.optim.Adam(trainable, lr=1e-2)
                                elif opt_name == "adamw":
                                    opt = torch.optim.AdamW(trainable, lr=1e-2)
                                else:
                                    opt = torch.optim.SGD(trainable, lr=1e-2)
                            opt.zero_grad()
                            out_t = model(*in_args, **in_kwargs)
                            tt = _extract_out(out_t, binding_spec)
                            loss_name = str(binding_spec.get("loss_fn", "mse")).lower()
                            if loss_name == "cross_entropy" and tt.ndim >= 2:
                                tgt = torch.zeros(tt.shape[0], dtype=torch.long, device=tt.device)
                                loss = torch.nn.functional.cross_entropy(tt.float(), tgt)
                            elif loss_name == "l1":
                                loss = tt.float().abs().mean()
                            elif loss_name == "bce_with_logits":
                                loss = torch.nn.functional.binary_cross_entropy_with_logits(tt.float(), torch.zeros_like(tt.float()))
                            else:
                                loss = tt.float().pow(2).mean()
                            loss_fin = bool(torch.isfinite(loss).all().item())
                            loss_rg = bool(loss.requires_grad)
                            if not loss_fin:
                                behav["training_step"] = {"loss_finite": False, "loss_requires_grad": loss_rg, "error": "Loss is NaN or Inf"}
                            elif not loss_rg:
                                behav["training_step"] = {"loss_finite": True, "loss_requires_grad": False, "error": "Detached loss: requires_grad is False"}
                            else:
                                loss.backward()
                                grads_ok = 0
                                grads_fin = True
                                for p in trainable:
                                    if p.grad is not None:
                                        if not bool(torch.isfinite(p.grad).all().item()):
                                            grads_fin = False
                                            break
                                        if float(p.grad.abs().max().item()) > 0.0:
                                            grads_ok += 1
                                if not grads_fin:
                                    behav["training_step"] = {"loss_finite": True, "loss_requires_grad": True, "grads_finite": False, "error": "Non-finite (NaN/Inf) gradients detected"}
                                elif grads_ok == 0:
                                    behav["training_step"] = {"loss_finite": True, "loss_requires_grad": True, "grads_finite": True, "grads_with_norm": 0, "error": "All parameter gradients are None or zero (detached graph)"}
                                else:
                                    opt.step()
                                    max_delta = max(float((p.detach() - b).abs().max().item()) for p, b in zip(trainable, before_tr))
                                    frozen_delta = max((float((p.detach() - b).abs().max().item()) for p, b in zip(frozen, before_fr)), default=0.0)
                                    all_fin = all(bool(torch.isfinite(p.detach()).all().item()) for p in trainable)
                                    trn_obs = {
                                        "loss_value": float(loss.detach().item()),
                                        "loss_finite": True,
                                        "loss_requires_grad": True,
                                        "trainable_param_count": len(trainable),
                                        "frozen_param_count": len(frozen),
                                        "grads_finite": True,
                                        "grads_with_norm": grads_ok,
                                        "max_param_delta": max_delta,
                                        "frozen_max_delta": frozen_delta,
                                        "params_finite_after_step": all_fin,
                                    }
                                    if not all_fin:
                                        trn_obs["error"] = "Parameters became NaN/Inf after optimizer.step()"
                                    elif max_delta <= 0.0:
                                        trn_obs["error"] = "Optimizer step did not update any trainable parameter (delta=0)"
                                    elif frozen and frozen_delta > 0.0:
                                        trn_obs["error"] = f"Frozen parameter mutated during optimizer step (delta={frozen_delta})"
                                    behav["training_step"] = trn_obs
                    except Exception as te:
                        behav["training_step"] = {"error": f"{type(te).__name__}: {te}"}
                    behav["timings_ms"]["training_step"] = round((_time.monotonic() - t_t0) * 1000.0, 2)

                # Checkpoint round-trip behavior check
                if binding_spec.get("run_checkpoint_roundtrip"):
                    t_k0 = _time.monotonic()
                    try:
                        model.eval()
                        with torch.no_grad():
                            ref_out = model(*in_args, **in_kwargs)
                            ref_t = _extract_out(ref_out, binding_spec)
                        with tempfile.TemporaryDirectory() as td:
                            ck_p = pathlib.Path(td) / "rt.pt"
                            torch.save(model.state_dict(), str(ck_p))
                            ck_bytes = int(ck_p.stat().st_size)
                            torch.manual_seed(999)
                            model2 = factory(**fkwargs)
                            if hasattr(model2, "to"):
                                model2 = model2.to(dev)
                            state = torch.load(str(ck_p), map_location=dev, weights_only=True)
                            model2.load_state_dict(state)
                            model2.eval()
                            p_diffs = [float((p1.detach().float() - p2.detach().float()).abs().max().item()) for p1, p2 in zip(model.parameters(), model2.parameters())]
                            p_max_diff = max(p_diffs, default=0.0)
                            with torch.no_grad():
                                rel_out = model2(*in_args, **in_kwargs)
                                rel_t = _extract_out(rel_out, binding_spec)
                            diff = float((ref_t.float() - rel_t.float()).abs().max().item())
                            rt_obs = {
                                "checkpoint_bytes": ck_bytes,
                                "reloaded_into_fresh_instance": True,
                                "param_max_abs_diff": p_max_diff,
                                "max_abs_diff": diff,
                            }
                            if p_max_diff >= 1e-6:
                                rt_obs["error"] = f"Restored parameters diverged (param_max_abs_diff={p_max_diff})"
                            elif diff >= 1e-5:
                                rt_obs["error"] = f"Reloaded output diverged (max_abs_diff={diff})"
                            behav["checkpoint_roundtrip"] = rt_obs
                    except Exception as ce:
                        behav["checkpoint_roundtrip"] = {"error": f"{type(ce).__name__}: {ce}"}
                    behav["timings_ms"]["checkpoint_roundtrip"] = round((_time.monotonic() - t_k0) * 1000.0, 2)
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
        timeout_seconds: float = 150.0,
        prep_timeout_seconds: float = 180.0,
        seed: int = DEFAULT_SEED,
    ):
        self.evidence_root = evidence_root
        self.ulvo_bin = ulvo_bin
        env_exec_t = os.environ.get("UTAVO_DL_EXEC_TIMEOUT_SECONDS")
        env_prep_t = os.environ.get("UTAVO_DL_PREP_TIMEOUT_SECONDS")
        self.timeout_seconds = float(env_exec_t) if env_exec_t else timeout_seconds
        self.prep_timeout_seconds = float(env_prep_t) if env_prep_t else prep_timeout_seconds
        self.seed = seed

    def _run_ulvo_python(
        self,
        ulvo_exe: str,
        root_resolved: Path,
        code: str,
        extra_args: Optional[List[str]] = None,
        reuse_session_id: Optional[str] = None,
    ) -> Any:
        import tempfile
        with tempfile.TemporaryDirectory(prefix="utavo_dl_probe_") as pdir:
            script_path = Path(pdir) / "probe.py"
            script_path.write_text(code, encoding="utf-8")
            argv = ["python", str(script_path)]
            if extra_args:
                argv.extend(extra_args)
            client = UlvoNativeAgentClient(ulvo_bin=ulvo_exe)
            res_list = client.run_scoped_probes(
                project_root=root_resolved,
                commands=[argv],
                prep_timeout_seconds=self.prep_timeout_seconds,
                exec_timeout_seconds=self.timeout_seconds,
                reuse_session_id=reuse_session_id,
            )
            return res_list[0]

    def execute_plan(
        self,
        project_root: Path,
        classification: ProductClassification,
        plan: QualificationPlan,
        approved: bool = False,
        expected_plan_id: Optional[str] = None,
        project_name: Optional[str] = None,
        reuse_session_id: Optional[str] = None,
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

        needs_fwd = any(
            r.check_kind in {
                "dl.capability.model_forward_behavior",
                "dl.category.image_classifier_contract",
                "dl.category.sequence_model_contract",
                "dl.category.generative_model_contract",
                "dl.category.vision_multimodal_contract",
                "dl.category.object_detector_contract",
                "dl.robustness.numerical_and_shape_perturbation",
            }
            for r in plan.applicable_requirements
        )
        needs_det = any(r.check_kind == "dl.category.object_detector_contract" for r in plan.applicable_requirements)
        needs_v3 = any(r.check_kind == "dl.robustness.numerical_and_shape_perturbation" for r in plan.applicable_requirements)
        needs_trn = any(r.check_kind == "dl.capability.training_step_behavior" for r in plan.applicable_requirements)
        needs_rt = any(r.check_kind == "dl.capability.checkpoint_roundtrip_behavior" for r in plan.applicable_requirements)
        raw_binding = (classification.contract or {}).get("dl_model_binding")
        binding_payload = None
        binding_validation_error = None
        if raw_binding is not None and (needs_fwd or needs_trn or needs_rt or needs_det or needs_v3):
            b_ok, b_err = validate_dl_model_binding(raw_binding)
            if not b_ok:
                binding_validation_error = b_err
            else:
                binding_payload = {
                    **raw_binding,
                    "project_root": str(root_resolved),
                    "run_training_step": bool(needs_trn or raw_binding.get("run_training_step")),
                    "run_checkpoint_roundtrip": bool(needs_rt or raw_binding.get("run_checkpoint_roundtrip")),
                    "run_object_detector": bool(needs_det),
                    "run_robustness_v3": bool(needs_v3),
                }

        # Single bounded ULVO scoped session invocation (native agent -> CLI session -> CLI run fallback)
        probe_res = self._run_ulvo_python(
            ulvo_exe,
            root_resolved,
            _COMBINED_PROBE_CODE,
            extra_args=([json.dumps([str(p) for p in sample_ckpts])] + ([json.dumps(binding_payload)] if binding_payload else [])),
            reuse_session_id=reuse_session_id,
        )
        probe_json = _extract_last_json_object(probe_res.stdout or "")
        (ev_dir / "combined_probe.stdout.txt").write_text(probe_res.stdout or "", encoding="utf-8")
        (ev_dir / "combined_probe.stderr.txt").write_text(probe_res.stderr or "", encoding="utf-8")
        receipt_meta = {
            "transport": getattr(probe_res, "transport", "ulvo_cli_run"),
            "session_id": getattr(probe_res, "session_id", None),
            "exit_code": probe_res.exit_code,
            "timed_out": probe_res.timed_out,
            "timeout_source": getattr(probe_res, "timeout_source", None),
            "failure_classification": getattr(probe_res, "failure_classification", FailureClassification.NONE),
            "prep_duration_ms": getattr(probe_res, "prep_duration_ms", 0.0),
            "exec_duration_ms": getattr(probe_res, "exec_duration_ms", 0.0),
            "cleanup_duration_ms": getattr(probe_res, "cleanup_duration_ms", 0.0),
            "native_receipt": (
                getattr(probe_res, "native_receipt", None)
                or (getattr(probe_res, "receipt", None) or {}).get("native_ulvo_receipt")
            ),
        }
        _nr = receipt_meta["native_receipt"] if isinstance(receipt_meta["native_receipt"], dict) else {}
        receipt_meta["native_receipt_schema"] = _nr.get("schema_version")
        receipt_meta["execution_id"] = _nr.get("execution_id") or (getattr(probe_res, "receipt", None) or {}).get("execution_id")
        receipt_meta["runtime_executable"] = _nr.get("runtime_executable")
        receipt_meta["spec_hash"] = _nr.get("spec_hash")
        (ev_dir / "ulvo_execution_receipt.json").write_text(json.dumps(receipt_meta, indent=2), encoding="utf-8")
        prov.binding_summary = {
            "execution_mode": receipt_meta["transport"],
            "session_id": receipt_meta["session_id"],
            "behavioral_binding_provided": binding_payload is not None,
            "behavioral_binding_valid": binding_validation_error is None,
            "prep_duration_ms": receipt_meta["prep_duration_ms"],
            "exec_duration_ms": receipt_meta["exec_duration_ms"],
            "cleanup_duration_ms": receipt_meta["cleanup_duration_ms"],
        }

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
                fc = getattr(probe_res, "failure_classification", FailureClassification.NONE)
                if ok:
                    verdict = RequirementVerdict.PASSED
                elif probe_res.timed_out or fc in (FailureClassification.INFRASTRUCTURE_TIMEOUT, FailureClassification.ENVIRONMENT_PREPARATION_FAILURE, FailureClassification.DEPENDENCY_ACQUISITION_FAILURE):
                    verdict = RequirementVerdict.ERROR
                elif fc == FailureClassification.RUNTIME_UNAVAILABLE:
                    verdict = RequirementVerdict.BLOCKED
                else:
                    verdict = RequirementVerdict.FAILED
                msg = (
                    f"ULVO resolved and executed canonical project runtime cleanly via {receipt_meta['transport']} (python={(probe_json or {}).get('python')})."
                    if ok
                    else f"ULVO runtime resolution {verdict.value} (classification={fc}, exit_code={probe_res.exit_code}, timed_out={probe_res.timed_out}): {(probe_res.stderr or '')[:200]}"
                )
                details = {
                    "verification_mode": "runtime_behavioral_ulvo",
                    "required_depth": "V2_behavioral",
                    "verification_depth": "V2_behavioral" if ok else "V0_unverified",
                    "depth_achieved": ok,
                    "ulvo_executable": str(ulvo_exe),
                    "transport": receipt_meta["transport"],
                    "session_id": receipt_meta["session_id"],
                    "exit_code": probe_res.exit_code,
                    "timed_out": probe_res.timed_out,
                    "timeout_source": receipt_meta["timeout_source"],
                    "failure_classification": fc if not ok else FailureClassification.NONE,
                }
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
                        "timeout_source": receipt_meta["timeout_source"],
                        "failure_classification": receipt_meta["failure_classification"],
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
                        "probe_timed_out": probe_res.timed_out,
                        "timeout_source": receipt_meta["timeout_source"],
                        "failure_classification": receipt_meta["failure_classification"],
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
                    "dl.category.image_classifier_contract",
                    "dl.category.sequence_model_contract",
                    "dl.category.generative_model_contract",
                    "dl.category.vision_multimodal_contract",
                    "dl.category.object_detector_contract",
                    "dl.robustness.numerical_and_shape_perturbation",
                ):
                    obs = {
                        "binding_provided": binding_payload is not None,
                        "binding_validation_error": binding_validation_error,
                        "exit_code": probe_res.exit_code,
                        "probe_timed_out": probe_res.timed_out,
                        "timeout_source": receipt_meta["timeout_source"],
                        "failure_classification": receipt_meta["failure_classification"],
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
