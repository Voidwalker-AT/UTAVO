"""UTAVO v1.5.0 Phase R3 — Read-only GitHub Actions workflow inspection (untrusted input)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import yaml

SECRET_REF_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")
KNOWN_ADAPTER_ACTIONS = frozenset({
    "actions/checkout", "actions/setup-python", "actions/setup-node",
    "actions/setup-dotnet", "dtolnay/rust-toolchain",
    "actions/upload-artifact", "actions/download-artifact",
})
EXTERNAL_SERVICE_ACTIONS = frozenset({
    "softprops/action-gh-release", "pypa/gh-action-pypi-publish",
    "docker/login-action", "docker/build-push-action", "actions/deploy-pages",
})


def classify_workflow_step(step: Dict[str, Any]) -> Dict[str, Any]:
    name = str(step.get("name") or step.get("id") or step.get("uses") or "unnamed_step")
    uses = step.get("uses")
    run_cmd = step.get("run")
    raw_blob = yaml.safe_dump(step, sort_keys=False)
    secret_names = sorted(set(SECRET_REF_RE.findall(raw_blob)))

    if secret_names:
        classification = "REQUIRES_SECRET"
        reason = f"References GitHub Secrets by name only: {secret_names}"
    elif isinstance(uses, str) and uses.strip():
        action_base = uses.split("@", 1)[0].strip()
        if action_base in EXTERNAL_SERVICE_ACTIONS or "release" in action_base.lower() or "publish" in action_base.lower():
            classification = "REQUIRES_EXTERNAL_SERVICE"
            reason = f"External publication/service action '{uses}' cannot be reproduced locally"
        elif action_base in KNOWN_ADAPTER_ACTIONS:
            classification = "REQUIRES_APPROVED_ADAPTER"
            reason = f"Known setup/artifact action '{uses}' maps to an approved local UTAVO adapter"
        else:
            classification = "UNSUPPORTED"
            reason = f"Third-party action '{uses}' is untrusted and unsupported for automatic local execution"
    elif isinstance(run_cmd, str) and run_cmd.strip():
        if "${{" in run_cmd and "matrix." not in run_cmd and "env." not in run_cmd:
            classification = "UNSUPPORTED"
            reason = "Shell step contains unsupported GitHub Actions expression"
        else:
            classification = "LOCALLY_REPRODUCIBLE"
            reason = "Bounded shell command candidate (requires explicit operator approval before execution)"
    else:
        classification = "UNSUPPORTED"
        reason = "Step has neither 'run' nor 'uses'"

    return {
        "name": name, "uses": uses, "has_run": bool(run_cmd),
        "classification": classification, "reason": reason,
        "required_secrets": secret_names, "approval_required_before_execution": True,
    }


def inspect_workflow_file(path: Path) -> Dict[str, Any]:
    raw_text = Path(path).read_text(encoding="utf-8", errors="replace")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        return {"file": str(path), "valid_yaml": False, "error": "Root YAML is not a mapping"}

    wf_name = str(data.get("name") or Path(path).name)
    all_secrets = sorted(set(SECRET_REF_RE.findall(raw_text)))
    jobs_raw = data.get("jobs") or {}
    jobs_out: List[Dict[str, Any]] = []
    proposed_stages: List[Dict[str, Any]] = []
    counts = {k: 0 for k in ("LOCALLY_REPRODUCIBLE", "REQUIRES_APPROVED_ADAPTER", "REQUIRES_EXTERNAL_SERVICE", "REQUIRES_SECRET", "UNSUPPORTED")}

    for jid, jdef in (jobs_raw.items() if isinstance(jobs_raw, dict) else []):
        if not isinstance(jdef, dict):
            continue
        runs_on = jdef.get("runs-on")
        needs = [jdef["needs"]] if isinstance(jdef.get("needs"), str) else (list(jdef["needs"]) if isinstance(jdef.get("needs"), list) else [])
        matrix = ((jdef.get("strategy") or {}).get("matrix")) if isinstance(jdef.get("strategy"), dict) else None
        steps_out = []
        for st in (jdef.get("steps") or []):
            if isinstance(st, dict):
                cs = classify_workflow_step(st)
                steps_out.append(cs)
                counts[cs["classification"]] += 1
                if cs["classification"] == "LOCALLY_REPRODUCIBLE":
                    proposed_stages.append({"job_id": jid, "step_name": cs["name"], "runner": runs_on, "approval_required": True})
        jobs_out.append({
            "job_id": jid, "runs_on": runs_on, "needs": needs,
            "has_matrix": bool(matrix), "matrix_keys": sorted(matrix.keys()) if isinstance(matrix, dict) else [],
            "condition": jdef.get("if"), "step_count": len(steps_out), "steps": steps_out,
        })

    return {
        "file": str(path), "valid_yaml": True, "workflow_name": wf_name,
        "untrusted_input_executed": False, "required_secrets_names_only": all_secrets,
        "jobs": jobs_out, "classification_counts": counts,
        "proposed_reviewable_stages": proposed_stages, "exact_github_actions_parity_claimed": False,
    }


def inspect_repository_workflows(repo_root: Path) -> Dict[str, Any]:
    wf_dir = Path(repo_root) / ".github" / "workflows"
    if not wf_dir.is_dir():
        return {"repo_root": str(repo_root), "workflows_found": 0, "workflows": []}
    files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    analyses = [inspect_workflow_file(f) for f in files]
    return {"repo_root": str(repo_root), "workflows_found": len(analyses), "workflows": analyses}
