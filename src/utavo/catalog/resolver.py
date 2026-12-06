"""Deterministic applicability resolution and plan-identity hashing for UTAVO qualification."""

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..execution.bindings import (
    PROFILE_REQUIRED_OPERATIONS,
    load_python_callable_bridge,
    validate_binding_contract,
)
from ..models.qualification import (
    PlannedRequirement,
    ProductClassification,
    QualificationPlan,
    RequirementLevel,
)
from .loader import CatalogError, CentralCatalog

_LEVEL_ORDER = {
    RequirementLevel.L0_UNIVERSAL: 0,
    RequirementLevel.L1_DOMAIN: 1,
    RequirementLevel.L2_CATEGORY: 2,
    RequirementLevel.L3_CAPABILITY: 3,
    RequirementLevel.L4_PROJECT: 4,
}


def compute_plan_id(
    *,
    project_root: Optional[str],
    domains: List[str],
    categories: List[str],
    capabilities: List[str],
    resolved_profile_ids: List[str],
    profile_versions: Dict[str, str],
    contract: Dict[str, Any],
    catalog_version: str,
    catalog_hash: str,
    applicable_requirements: List[PlannedRequirement],
    seed: int = 20260412,
) -> str:
    """Compute a deterministic SHA-256 identity from meaningful execution inputs (including seed)."""
    payload = {
        "project_root": project_root or "",
        "seed": seed,
        "domains": sorted(set(domains)),
        "categories": sorted(set(categories)),
        "capabilities": sorted(set(capabilities)),
        "resolved_profile_ids": sorted(set(resolved_profile_ids)),
        "profile_versions": dict(sorted(profile_versions.items())),
        "contract": contract,
        "catalog_version": catalog_version,
        "catalog_hash": catalog_hash,
        "applicable_requirements": [
            {
                "id": r.requirement_id,
                "version": r.requirement_version,
                "level": r.level.value,
                "mandatory": r.mandatory,
                "adapter_type": r.adapter_type,
                "check_kind": r.check_kind,
            }
            for r in applicable_requirements
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def resolve_qualification_plan(
    catalog: CentralCatalog,
    classification: ProductClassification,
    project_root: Optional[Path] = None,
    seed: int = 20260412,
) -> QualificationPlan:
    """Deterministically validate classification and resolve applicable requirements.

    Strict trust rules:
    - Empty classifications fail clearly (cannot qualify on L0 alone).
    - Unknown domains, categories, capabilities, or profiles fail clearly with CatalogError.
    - Mismatched explicit profiles vs declared categories fail clearly.
    - Mandatory L2 product-category requirements cannot be bypassed by omitting capabilities.
    - Duplicates are deduplicated deterministically (mandatory overrides optional).
    - Conflicting requirements and invalid contracts (e.g. benign_args == invalid_args)
      are surfaced explicitly rather than silently ignored.
    """
    if (
        not classification.domains
        and not classification.categories
        and not classification.profile_ids
    ):
        raise CatalogError(
            "Empty product classification: declare at least one domain/category or profile."
        )

    known_domains = catalog.known_domains
    known_categories = catalog.known_categories
    known_capabilities = catalog.known_capabilities

    unknown_domains = sorted(d for d in classification.domains if d not in known_domains)
    if unknown_domains:
        raise CatalogError(
            f"Unknown domain(s): {', '.join(unknown_domains)}. Known: {', '.join(sorted(known_domains))}"
        )

    unknown_categories = sorted(c for c in classification.categories if c not in known_categories)
    if unknown_categories:
        raise CatalogError(
            f"Unknown product category(ies): {', '.join(unknown_categories)}. Known: {', '.join(sorted(known_categories))}"
        )

    unknown_caps = sorted(c for c in classification.capabilities if c not in known_capabilities)
    if unknown_caps:
        raise CatalogError(
            f"Unknown advertised capability(ies): {', '.join(unknown_caps)}. Known: {', '.join(sorted(known_capabilities))}"
        )

    domains = set(classification.domains)
    categories = set(classification.categories)
    capabilities = set(classification.capabilities)

    resolved_profile_ids: List[str] = []
    explicit_profile_categories = set()
    for pid in classification.profile_ids:
        prof = catalog.get_profile(pid)  # raises CatalogError if unknown
        if pid not in resolved_profile_ids:
            resolved_profile_ids.append(pid)
        domains.add(prof.domain)
        explicit_profile_categories.add(prof.category)

    # Check mismatched explicit profile vs declared category
    if classification.profile_ids and classification.categories:
        unmatched_cats = sorted(c for c in classification.categories if c not in explicit_profile_categories)
        if unmatched_cats:
            raise CatalogError(
                f"Mismatched classification: declared category(ies) {', '.join(unmatched_cats)} "
                f"do not match selected profile(s) {', '.join(sorted(classification.profile_ids))}."
            )

    categories.update(explicit_profile_categories)

    for prof in catalog.list_profiles():
        if prof.category in categories and prof.id not in resolved_profile_ids:
            resolved_profile_ids.append(prof.id)
            domains.add(prof.domain)

    if not resolved_profile_ids:
        raise CatalogError(
            "Classification matched no qualification profile; declare a valid product category or profile."
        )

    resolved_profile_ids.sort()
    profile_versions = {pid: catalog.get_profile(pid).version for pid in resolved_profile_ids}

    selected: Dict[str, Tuple[bool, str, Optional[str]]] = {}
    duplicates: List[str] = []

    def _add(req_id: str, mandatory: bool, reason: str, source_profile: Optional[str] = None) -> None:
        if req_id in selected:
            if req_id not in duplicates:
                duplicates.append(req_id)
            prev_mand, prev_reason, prev_prof = selected[req_id]
            selected[req_id] = (
                prev_mand or mandatory,
                prev_reason if (prev_mand or not mandatory) else reason,
                prev_prof or source_profile,
            )
        else:
            selected[req_id] = (mandatory, reason, source_profile)

    prerequisite_ids: List[str] = []
    for pid in resolved_profile_ids:
        prof = catalog.get_profile(pid)
        for req_id in prof.prerequisite_requirement_ids:
            _add(req_id, True, f"Mandatory prerequisite in profile '{pid}'", pid)
            if req_id not in prerequisite_ids:
                prerequisite_ids.append(req_id)
        for req_id in prof.mandatory_requirement_ids:
            _add(req_id, True, f"Mandatory in profile '{pid}'", pid)
        for req_id in prof.optional_requirement_ids:
            _add(req_id, False, f"Optional in profile '{pid}'", pid)
        for cap, req_ids in sorted(prof.capability_requirement_ids.items()):
            if cap in capabilities:
                for req_id in req_ids:
                    req = catalog.get_requirement(req_id)
                    _add(req_id, req.mandatory, f"Advertised capability '{cap}' in profile '{pid}'", pid)

    for req in catalog.list_requirements():
        if req.level == RequirementLevel.L0_UNIVERSAL:
            _add(req.id, req.mandatory, "Universal requirement (L0)")
        elif req.level == RequirementLevel.L1_DOMAIN:
            matched = sorted(d for d in req.domains if d in domains)
            if matched:
                _add(req.id, req.mandatory, f"Declared domain(s): {', '.join(matched)}")
        elif req.level == RequirementLevel.L2_CATEGORY:
            matched = sorted(c for c in req.categories if c in categories)
            if matched:
                _add(req.id, req.mandatory, f"Declared category: {', '.join(matched)}")
        elif req.level == RequirementLevel.L3_CAPABILITY:
            matched_caps = sorted(c for c in req.capabilities if c in capabilities)
            cat_ok = (not req.categories) or any(c in categories for c in req.categories)
            if matched_caps and cat_ok:
                _add(req.id, req.mandatory, f"Advertised capability: {', '.join(matched_caps)}")

    applicable: List[PlannedRequirement] = []
    non_applicable: List[PlannedRequirement] = []

    all_reqs = sorted(
        catalog.requirements.values(),
        key=lambda r: (_LEVEL_ORDER.get(r.level, 99), r.id),
    )

    for req in all_reqs:
        if req.id in selected:
            mandatory, reason, source_profile = selected[req.id]
            applicable.append(
                PlannedRequirement(
                    requirement_id=req.id,
                    requirement_version=req.version,
                    level=req.level,
                    title=req.title,
                    mandatory=mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    reason=reason,
                    applicable=True,
                    source_profile_id=source_profile,
                    test_definition_ref=req.test_definition_ref,
                )
            )
        else:
            if req.level == RequirementLevel.L3_CAPABILITY:
                na_reason = f"Capability not advertised: {', '.join(req.capabilities)}"
            elif req.level == RequirementLevel.L2_CATEGORY:
                na_reason = f"Category not declared: {', '.join(req.categories)}"
            elif req.level == RequirementLevel.L1_DOMAIN:
                na_reason = f"Domain not declared: {', '.join(req.domains)}"
            else:
                na_reason = "Not applicable to declared product classification"
            non_applicable.append(
                PlannedRequirement(
                    requirement_id=req.id,
                    requirement_version=req.version,
                    level=req.level,
                    title=req.title,
                    mandatory=req.mandatory,
                    adapter_type=req.adapter_type,
                    check_kind=req.check_kind,
                    reason=na_reason,
                    applicable=False,
                    test_definition_ref=req.test_definition_ref,
                )
            )

    applicable_ids = {r.requirement_id for r in applicable}
    conflicts: List[str] = []
    for req in all_reqs:
        if req.id not in applicable_ids:
            continue
        for other_id in sorted(req.conflicts_with):
            if other_id in applicable_ids:
                pair = tuple(sorted((req.id, other_id)))
                msg = f"Conflicting requirements selected: '{pair[0]}' conflicts with '{pair[1]}'"
                if msg not in conflicts:
                    conflicts.append(msg)

    # Check required contract fields and adversarial identical benign/invalid args
    contract = classification.contract or {}
    has_binding = "binding" in contract and contract.get("binding") is not None
    missing_fields: List[str] = []
    for pid in resolved_profile_ids:
        prof = catalog.get_profile(pid)
        for field in prof.required_contract_fields:
            if field == "entrypoint" and has_binding and pid in PROFILE_REQUIRED_OPERATIONS:
                continue
            if not contract.get(field) and field not in missing_fields:
                missing_fields.append(field)
    if "cli.machine_readable_output" in capabilities and not contract.get("json_args"):
        if "json_args" not in missing_fields:
            missing_fields.append("json_args")

    contract_issues: List[str] = []
    benign_args = contract.get("benign_args")
    invalid_args = contract.get("invalid_args")
    if isinstance(benign_args, list) and isinstance(invalid_args, list) and benign_args and benign_args == invalid_args:
        contract_issues.append(
            "Invalid CLI contract: 'benign_args' and 'invalid_args' are identical."
        )

    plan_contract = dict(contract)
    if has_binding:
        required_ops: List[str] = []
        for pid in resolved_profile_ids:
            for op in PROFILE_REQUIRED_OPERATIONS.get(pid, []):
                if op not in required_ops:
                    required_ops.append(op)
        normalized_binding, binding_issues = validate_binding_contract(
            contract.get("binding"), required_operations=required_ops
        )
        if binding_issues:
            contract_issues.extend(binding_issues)
        else:
            _, b_ver, b_hash = load_python_callable_bridge()
            plan_contract = {
                **contract,
                "binding": normalized_binding,
                "__bridge_version__": b_ver,
                "__bridge_hash__": b_hash,
            }

    scope_parts = [f"{pid}@{profile_versions[pid]}" for pid in resolved_profile_ids]
    cap_suffix = f" + capabilities[{', '.join(sorted(capabilities))}]" if capabilities else ""
    qualification_scope = (
        f"Scoped to {', '.join(scope_parts)}{cap_suffix} (catalog v{catalog.version}); "
        "not a claim of complete product correctness or external certification."
    )

    root_str = str(project_root.resolve()) if project_root is not None else None
    plan_id = compute_plan_id(
        project_root=root_str,
        domains=sorted(domains),
        categories=sorted(categories),
        capabilities=sorted(capabilities),
        resolved_profile_ids=resolved_profile_ids,
        profile_versions=profile_versions,
        contract=plan_contract,
        catalog_version=catalog.version,
        catalog_hash=catalog.content_hash,
        applicable_requirements=applicable,
        seed=seed,
    )

    return QualificationPlan(
        plan_id=plan_id,
        project_id=classification.project_id,
        project_root=root_str,
        seed=seed,
        catalog_version=catalog.version,
        catalog_hash=catalog.content_hash,
        resolved_profile_ids=resolved_profile_ids,
        profile_versions=profile_versions,
        qualification_scope=qualification_scope,
        applicable_requirements=applicable,
        prerequisite_requirement_ids=sorted(prerequisite_ids),
        non_applicable_requirements=non_applicable,
        deduplicated_requirement_ids=sorted(duplicates),
        missing_contract_fields=sorted(missing_fields),
        contract_issues=contract_issues,
        conflicts=conflicts,
    )
