"""UTAVO-owned packaged Python-callable verification bridge (v1.0.0).

Executed strictly inside the target project's ULVO-managed Python environment.
- Pure Python standard library only (zero UTAVO install required in target env).
- Imports ONLY the explicitly approved module/callable declared in the binding.
- Records actual resolved module file path and origin classification
  ('project_local', 'ulvo_env_package', 'stdlib', or 'external_unexpected').
- Refuses to pass if the module resolves outside the target project and target ULVO env.
- Distinguishes expected input-rejection exceptions from import errors, missing callables,
  unexpected invocation exceptions, and unsupported return types.
- Never receives expected outputs, acceptance tolerances, or authoritative verdicts.
"""

import importlib
import importlib.util
import inspect
import json
import os
import sys
import sysconfig

BRIDGE_VERSION = "1.0.0"
PROTOCOL_VERSION = "1.0"


def _norm(path_str: str) -> str:
    cleaned = path_str[4:] if path_str.startswith("\\\\?\\") else path_str
    return os.path.normcase(os.path.realpath(cleaned))


def _is_within(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False


def _classify_module_origin(mod_file: str | None, project_root: str) -> str:
    if not mod_file:
        return "builtin_or_namespace"
    nf = _norm(mod_file)
    nr = _norm(project_root)
    if _is_within(nf, nr):
        return "project_local"
    np = _norm(sys.prefix)
    if _is_within(nf, np):
        return "ulvo_env_package"
    stdlib = sysconfig.get_path("stdlib")
    if stdlib and _is_within(nf, _norm(stdlib)):
        return "stdlib"
    return "external_unexpected"


def _to_json_tensor(val):
    if isinstance(val, tuple):
        return [_to_json_tensor(x) for x in val]
    if isinstance(val, list):
        return [_to_json_tensor(x) for x in val]
    return val


def main() -> int:
    raw = sys.stdin.read()
    try:
        envelope = json.loads(raw)
    except Exception as exc:
        print(
            json.dumps(
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "case_id": "",
                    "status": "bridge_error",
                    "error": {"code": "bridge_invalid_request", "message": str(exc)},
                    "bridge_meta": {"bridge_version": BRIDGE_VERSION},
                }
            )
        )
        return 0

    req = envelope.get("request") or {}
    op_spec = envelope.get("binding_op") or {}
    project_root = str(envelope.get("project_root") or os.getcwd())
    case_id = str(req.get("case_id", ""))
    operation = str(req.get("operation", ""))
    inputs = req.get("inputs") or {}
    model = req.get("model")
    expression = req.get("expression")
    wrt = req.get("differentiate_with_respect_to")
    dataset = req.get("dataset")
    loss = req.get("loss")
    optimizer = req.get("optimizer")
    steps = req.get("steps")
    frozen_parameters = req.get("frozen_parameters") or []
    db_operations = req.get("operations")
    scratch_db_path = req.get("scratch_db_path")

    mod_name = str(op_spec.get("module", ""))
    callable_path = str(op_spec.get("callable", ""))
    arg_mode = str(op_spec.get("arg_mode", "positional"))
    expected_err_types = set(op_spec.get("expected_input_error_types") or ["ValueError"])

    # Ensure target project_root takes precedence over any ambient working dir entry
    norm_root = os.path.realpath(project_root)
    if norm_root not in [os.path.realpath(p) for p in sys.path if p]:
        sys.path.insert(0, norm_root)
    elif sys.path and os.path.realpath(sys.path[0]) != norm_root:
        sys.path.insert(0, norm_root)

    bridge_meta = {
        "bridge_version": BRIDGE_VERSION,
        "module": mod_name,
        "callable": callable_path,
        "python_executable": sys.executable,
        "sys_prefix": sys.prefix,
        "resolved_module_file": None,
        "module_origin_kind": None,
        "pre_import_origin_checked": False,
    }

    def emit(payload: dict) -> int:
        payload.setdefault("protocol_version", PROTOCOL_VERSION)
        payload.setdefault("case_id", case_id)
        payload["bridge_meta"] = bridge_meta
        print(json.dumps(payload))
        return 0

    # Pre-import origin check for top-level (non-dotted) modules via find_spec so
    # an external module is rejected before executing its top-level import side effects.
    # (For dotted modules, find_spec imports parent packages first, so post-import
    # classification remains the authoritative check for dotted paths.)
    if "." not in mod_name and mod_name:
        bridge_meta["pre_import_origin_checked"] = True
        try:
            spec = importlib.util.find_spec(mod_name)
        except Exception:
            spec = None
        if spec is not None and spec.origin and spec.origin not in ("built-in", "frozen"):
            pre_resolved = os.path.realpath(spec.origin)
            pre_origin = _classify_module_origin(pre_resolved, norm_root)
            bridge_meta["resolved_module_file"] = pre_resolved
            bridge_meta["module_origin_kind"] = pre_origin
            if pre_origin == "external_unexpected":
                return emit(
                    {
                        "status": "bridge_error",
                        "error": {
                            "code": "pre_import_isolation_violation",
                            "message": (
                                f"Module '{mod_name}' resolved outside target project root and ULVO "
                                f"environment prior to import: {pre_resolved}"
                            ),
                        },
                    }
                )

    try:
        mod = importlib.import_module(mod_name)
    except Exception as exc:
        return emit(
            {
                "status": "bridge_error",
                "error": {
                    "code": f"import_error:{type(exc).__name__}",
                    "message": f"Failed to import target module '{mod_name}': {exc}",
                },
            }
        )

    raw_mod_file = getattr(mod, "__file__", None)
    resolved_file = os.path.realpath(raw_mod_file) if raw_mod_file else None
    origin_kind = _classify_module_origin(resolved_file, norm_root)
    bridge_meta["resolved_module_file"] = resolved_file
    bridge_meta["module_origin_kind"] = origin_kind

    if origin_kind == "external_unexpected":
        return emit(
            {
                "status": "bridge_error",
                "error": {
                    "code": "import_isolation_violation",
                    "message": (
                        f"Module '{mod_name}' resolved outside target project root and ULVO "
                        f"environment: {resolved_file}"
                    ),
                },
            }
        )

    target_obj = mod
    for attr in callable_path.split("."):
        if not hasattr(target_obj, attr):
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "missing_callable",
                        "message": f"Callable '{callable_path}' not found on module '{mod_name}'.",
                    },
                }
            )
        target_obj = getattr(target_obj, attr)

    if not callable(target_obj):
        return emit(
            {
                "status": "bridge_error",
                "error": {
                    "code": "not_callable",
                    "message": f"Attribute '{callable_path}' on '{mod_name}' is not callable.",
                },
            }
        )

    call_args: tuple = ()
    call_kwargs: dict = {}
    if arg_mode == "keyword":
        if operation == "differentiate":
            call_kwargs = {
                "expression": expression,
                "inputs": inputs,
                "differentiate_with_respect_to": wrt,
            }
        elif operation == "train":
            call_kwargs = {
                "model": model,
                "dataset": dataset,
                "loss": loss,
                "optimizer": optimizer,
                "steps": steps,
                "frozen_parameters": frozen_parameters,
            }
        elif operation == "db_session":
            call_kwargs = {
                "operations": db_operations,
                "scratch_db_path": scratch_db_path,
            }
        else:
            call_kwargs = dict(inputs)
            if model is not None:
                call_kwargs["model"] = model
    else:
        if operation in ("elementwise_add", "elementwise_multiply", "matmul"):
            call_args = (inputs["a"], inputs["b"])
        elif operation == "forward":
            call_args = (model, inputs["x"])
        elif operation == "differentiate":
            call_args = (expression, inputs, wrt)
        elif operation == "train":
            call_args = (model, dataset, loss, optimizer, steps, frozen_parameters)
        elif operation == "db_session":
            call_args = (db_operations, scratch_db_path)
        else:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_operation",
                        "message": f"Unsupported operation '{operation}' in bridge.",
                    },
                }
            )

    # Validate argument binding before invocation so signature mismatches are reported
    # as bridge_error:signature_mismatch rather than mistaken for domain-input rejection.
    try:
        sig = inspect.signature(target_obj)
    except (ValueError, TypeError):
        sig = None
    if sig is not None:
        try:
            sig.bind(*call_args, **call_kwargs)
        except TypeError as exc:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "signature_mismatch",
                        "message": f"Callable signature mismatch for '{callable_path}': {exc}",
                    },
                }
            )

    try:
        result = target_obj(*call_args, **call_kwargs)
    except Exception as exc:
        exc_name = type(exc).__name__
        if exc_name in expected_err_types:
            return emit(
                {
                    "status": "error",
                    "error": {
                        "code": f"input_rejected:{exc_name}",
                        "message": str(exc) or exc_name,
                    },
                }
            )
        return emit(
            {
                "status": "bridge_error",
                "error": {
                    "code": f"invocation_exception:{exc_name}",
                    "message": f"Unexpected {exc_name} during target invocation: {exc}",
                },
            }
        )

    if operation == "differentiate":
        if not isinstance(result, dict) or "value" not in result or "gradients" not in result:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": (
                            "Target differentiate callable must return a dict with "
                            f"'value' and 'gradients' keys; got {type(result).__name__}."
                        ),
                    },
                }
            )
        val_conv = _to_json_tensor(result["value"])
        grads_conv = _to_json_tensor(result["gradients"])
        try:
            json.dumps({"value": val_conv, "gradients": grads_conv})
        except (TypeError, ValueError) as exc:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": f"Target returned non-JSON-serializable gradient result: {exc}",
                    },
                }
            )
        return emit({"status": "ok", "value": val_conv, "gradients": grads_conv})

    if operation == "train":
        req_keys = (
            "initial_loss",
            "gradients",
            "updated_parameters",
            "step_losses",
            "step_parameters",
            "final_parameters",
            "final_loss",
        )
        if not isinstance(result, dict) or any(k not in result for k in req_keys):
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": (
                            "Target train callable must return a dict containing "
                            f"{', '.join(req_keys)}; got {type(result).__name__}."
                        ),
                    },
                }
            )
        train_out = {k: _to_json_tensor(result[k]) for k in req_keys}
        try:
            json.dumps(train_out)
        except (TypeError, ValueError) as exc:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": f"Target returned non-JSON-serializable training result: {exc}",
                    },
                }
            )
        return emit({"status": "ok", **train_out})

    if operation == "db_session":
        if not isinstance(result, dict) or not isinstance(result.get("results"), list):
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": (
                            "Target db_session callable must return a dict with a 'results' list; "
                            f"got {type(result).__name__}."
                        ),
                    },
                }
            )
        try:
            json.dumps(result["results"])
        except (TypeError, ValueError) as exc:
            return emit(
                {
                    "status": "bridge_error",
                    "error": {
                        "code": "unsupported_return_type",
                        "message": f"Target returned non-JSON-serializable db_session results: {exc}",
                    },
                }
            )
        return emit({"status": "ok", "results": result["results"]})

    converted = _to_json_tensor(result)
    try:
        json.dumps(converted)
    except (TypeError, ValueError) as exc:
        return emit(
            {
                "status": "bridge_error",
                "error": {
                    "code": "unsupported_return_type",
                    "message": f"Target returned non-JSON-serializable type {type(result).__name__}: {exc}",
                },
            }
        )

    return emit({"status": "ok", "output": converted})


if __name__ == "__main__":
    sys.exit(main())
