"""Universal qualification conclusion engine with explicit L0-L4 vs V0-V4 separation (Beta.3 Phase 7 & 10).

Design principles:
- Never invent a single arbitrary universal 0-100 score across heterogeneous domains.
- Always report explicit per-domain/per-category verdicts and exact denominators.
- Strictly distinguish Requirement Level (L0-L4) from Achieved Verification Depth (V0-V4).
- Support human-readable, full JSON, and compact agent-native renderings.
"""

from __future__ import annotations

from typing import Any, Dict, List

DEPTH_ORDER = {
    "V0_unverified": 0,
    "V1_structural": 1,
    "V2_behavioral": 2,
    "V3_robustness": 3,
    "V4_real_world": 4,
}


def _infer_requirement_depth(req: Dict[str, Any]) -> str:
    details = req.get("details") or {}
    if isinstance(details, dict) and details.get("verification_depth"):
        return str(details["verification_depth"])
    verdict = str(req.get("verdict", "")).lower()
    if verdict != "passed":
        return "V0_unverified"
    ck = str(req.get("check_kind", ""))
    if ".robustness." in ck:
        return "V3_robustness"
    if ck in {
        "ulvo.runtime_resolve",
        "software.root_exists",
        "dl.root_exists",
        "db.root_exists",
        "dl.model.dependency_manifest_valid",
        "dl.model.source_syntax_integrity",
        "dl.model.reproducibility_controls",
        "dl.model.finite_artifact_metrics",
        "dl.capability.training_pipeline_structure",
        "dl.capability.data_leakage_guard",
        "dl.capability.device_portability",
        "dl.capability.verification_entrypoint_present",
    }:
        return "V1_structural"
    return "V2_behavioral"


def build_universal_conclusion(report: Dict[str, Any]) -> Dict[str, Any]:
    """Construct a structured universal qualification conclusion from a consolidated report."""
    proj = report.get("project") or {}
    run = report.get("run") or {}
    reqs: List[Dict[str, Any]] = report.get("requirements") or []
    counts = report.get("counts") or {
        "total_requirements": len(reqs),
        "passed": sum(1 for r in reqs if r.get("verdict") == "passed"),
        "failed": sum(1 for r in reqs if r.get("verdict") == "failed"),
        "blocked": sum(1 for r in reqs if r.get("verdict") == "blocked"),
        "other": sum(1 for r in reqs if r.get("verdict") not in ("passed", "failed", "blocked")),
    }

    level_breakdown: Dict[str, Dict[str, int]] = {}
    depth_breakdown: Dict[str, int] = {k: 0 for k in DEPTH_ORDER}
    highest_depth = "V0_unverified"
    limitations: List[str] = []

    for r in reqs:
        lvl = str(r.get("level", "unknown"))
        verdict = str(r.get("verdict", "unknown"))
        lb = level_breakdown.setdefault(lvl, {"total": 0, "passed": 0, "failed": 0, "blocked": 0, "other": 0})
        lb["total"] += 1
        if verdict in ("passed", "failed", "blocked"):
            lb[verdict] += 1
        else:
            lb["other"] += 1

        d = _infer_requirement_depth(r)
        depth_breakdown[d] = depth_breakdown.get(d, 0) + 1
        if DEPTH_ORDER.get(d, 0) > DEPTH_ORDER.get(highest_depth, 0):
            highest_depth = d

        details = r.get("details") or {}
        lim = details.get("evidence_limitations") if isinstance(details, dict) else None
        if lim and lim not in limitations:
            limitations.append(str(lim))

    profiles = list(run.get("profile_ids") or [])
    per_profile_verdicts = []
    for pid in profiles:
        domain = pid.split(".")[0] if "." in pid else "unknown"
        per_profile_verdicts.append(
            {
                "profile_id": pid,
                "domain": domain,
                "qualification_verdict": run.get("qualification_verdict", "unknown"),
                "passed": counts.get("passed", 0),
                "total": counts.get("total_requirements", 0),
                "highest_achieved_depth": highest_depth,
            }
        )

    failures = report.get("failures") or []
    next_actions: List[str] = []
    if failures:
        for f in failures[:5]:
            next_actions.append(
                f"Resolve {f.get('requirement_id')} ({f.get('verdict')}): {str(f.get('message', ''))[:160]}"
            )
    elif highest_depth in ("V0_unverified", "V1_structural"):
        next_actions.append(
            "Provide declarative runtime/model bindings to advance achieved verification depth from V1_structural to V2_behavioral or V3_robustness."
        )
    elif highest_depth == "V2_behavioral":
        next_actions.append(
            "Add V3 robustness checks or L4 project tests to advance beyond V2_behavioral."
        )

    return {
        "conclusion_schema_version": "1.0",
        "project_name": proj.get("name"),
        "project_path": proj.get("path"),
        "run_id": run.get("run_id"),
        "plan_id": run.get("consolidated_plan_id"),
        "overall_verdict": run.get("overall_verdict"),
        "qualification_verdict": run.get("qualification_verdict"),
        "l4_verdict": run.get("l4_verdict"),
        "denominators": {
            "passed": counts.get("passed", 0),
            "failed": counts.get("failed", 0),
            "blocked": counts.get("blocked", 0),
            "other": counts.get("other", 0),
            "total": counts.get("total_requirements", 0),
        },
        "per_profile_verdicts": per_profile_verdicts,
        "requirement_levels": level_breakdown,
        "verification_depth_summary": {
            "highest_achieved_depth": highest_depth,
            "by_depth": depth_breakdown,
            "depth_vs_level_note": "Requirement levels (L0-L4) represent applicability scope; verification depths (V0-V4) represent achieved strength of evidence.",
        },
        "limitations": limitations[:8],
        "next_actions": next_actions,
    }


def render_conclusion_human(conclusion: Dict[str, Any]) -> str:
    d = conclusion["denominators"]
    vds = conclusion["verification_depth_summary"]
    lines = [
        f"UTAVO Qualification Conclusion — {conclusion.get('project_name')}",
        f"  Overall Verdict:       {conclusion.get('overall_verdict')} (Qualification: {conclusion.get('qualification_verdict')}, L4: {conclusion.get('l4_verdict')})",
        f"  Requirement Counts:    {d['passed']}/{d['total']} passed, {d['failed']} failed, {d['blocked']} blocked, {d['other']} other",
        f"  Highest Depth Achieved: {vds['highest_achieved_depth']} (V1={vds['by_depth'].get('V1_structural', 0)}, V2={vds['by_depth'].get('V2_behavioral', 0)}, V3={vds['by_depth'].get('V3_robustness', 0)}, V0={vds['by_depth'].get('V0_unverified', 0)})",
    ]
    if conclusion.get("per_profile_verdicts"):
        profs = ", ".join(p["profile_id"] for p in conclusion["per_profile_verdicts"])
        lines.append(f"  Profiles:              {profs}")
    if conclusion.get("next_actions"):
        lines.append("  Next Actions:")
        for a in conclusion["next_actions"]:
            lines.append(f"    - {a}")
    return "\n".join(lines)


def render_conclusion_agent_compact(conclusion: Dict[str, Any]) -> Dict[str, Any]:
    """Minimal-byte, high-signal JSON representation for AI agent consumers."""
    d = conclusion["denominators"]
    return {
        "project": conclusion.get("project_name"),
        "run_id": conclusion.get("run_id"),
        "verdict": conclusion.get("overall_verdict"),
        "qual_verdict": conclusion.get("qualification_verdict"),
        "l4_verdict": conclusion.get("l4_verdict"),
        "counts": f"{d['passed']}/{d['total']} passed ({d['failed']} failed, {d['blocked']} blocked)",
        "depth": conclusion["verification_depth_summary"]["highest_achieved_depth"],
        "profiles": [p["profile_id"] for p in conclusion.get("per_profile_verdicts") or []],
        "next_actions": (conclusion.get("next_actions") or [])[:3],
    }
