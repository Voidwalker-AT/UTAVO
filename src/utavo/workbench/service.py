"""Authoritative WorkbenchService for architecture mapping, custom tests, validation, scoping, automation policy, and backlog."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from uuid import UUID

from ..discovery.engine import DiscoveryEngine
from ..discovery.onboarding import inspect_project_for_onboarding
from ..persistence.database import Database
from ..persistence.repositories.project_repository import ProjectRepository
import hashlib
import shutil
from uuid import uuid4
from ..execution.process_control import (
    run_bounded_command,
    validate_command_arguments,
    validate_execution_scope,
)
from ..execution.safety_authority import (
    SafetyDecision,
    TargetClass,
    evaluate_execution_authority,
)
from ..execution.ulvo_agent_client import resolve_authoritative_vault_root
from ..models.policy import ExecutionPolicy
from .models import (
    ApprovalState,
    normalize_scope_kind,
    ArchitectureConflict,
    AutomationDecisionRecord,
    AutomationPermissions,
    AutomationPolicy,
    AutomationPreset,
    BacklogItemKind,
    CompatibilityStatus,
    CustomTestSpec,
    CustomTestType,
    ImprovementBacklogItem,
    MappingOrigin,
    ModuleKind,
    ModuleNode,
    ProductArchitectureRevision,
    ScopeKind,
    ScopedPlanProposal,
    StaleBinding,
    TestCompatibilityReport,
    _utc_now_iso,
    stable_hash,
)

_PRESET_PERMISSIONS: Dict[AutomationPreset, AutomationPermissions] = {
    AutomationPreset.MANUAL: AutomationPermissions(),
    AutomationPreset.ASSISTED: AutomationPermissions(
        auto_discover=True,
        auto_classify=True,
        auto_suggest_modules=True,
        auto_discover_tests=True,
        auto_suggest_tests=True,
        auto_validate_tests=True,
        auto_resolve_plans=True,
        auto_evaluate=True,
        auto_generate_reports=True,
        auto_suggest_improvements=True,
        auto_propose_retests=True,
    ),
    AutomationPreset.AUTOMATIC: AutomationPermissions(
        auto_discover=True,
        auto_classify=True,
        auto_suggest_modules=True,
        auto_update_mappings=True,
        auto_discover_tests=True,
        auto_suggest_tests=True,
        auto_validate_tests=True,
        auto_resolve_plans=True,
        auto_execute_approved=True,
        auto_evaluate=True,
        auto_generate_reports=True,
        auto_suggest_improvements=True,
        auto_propose_retests=True,
    ),
}

_UNSAFE_SHELL_PATTERNS = (
    re.compile(r"\brm\s+-rf\s+/", re.IGNORECASE),
    re.compile(r"\bformat\s+[a-z]:", re.IGNORECASE),
    re.compile(r"\b(sc|net)\s+(stop|delete|config)\b", re.IGNORECASE),
    re.compile(r"\bStop-Service\b|\bSet-Service\b|\bRemove-Item\s+-Recurse\s+-Force\s+[a-z]:\\", re.IGNORECASE),
    re.compile(r"C:\\Windows|C:\\Program Files|/etc/|/usr/", re.IGNORECASE),
)

_EXTERNAL_URL_PATTERN = re.compile(r"https?://(?!127\.0\.0\.1|localhost|\[::1\])[^\s\"']+", re.IGNORECASE)


class WorkbenchService:
    """Unified workbench operations over UTAVO's existing SQLite database."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.projects = ProjectRepository(db)

    def _get_project_root(self, project_id: str) -> Path:
        proj = self.projects.get_by_id(UUID(project_id))
        if proj is None:
            raise ValueError(f"Unknown project_id: {project_id}")
        return Path(proj.path)

    # ------------------------------------------------------------------
    # PHASE 4 & 5: Editable Versioned Architecture & Module Mapping
    # ------------------------------------------------------------------

    def get_latest_architecture(self, project_id: str) -> Optional[ProductArchitectureRevision]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT payload FROM architecture_revisions WHERE project_id = ? ORDER BY revision_number DESC LIMIT 1",
                (project_id,),
            ).fetchone()
        if not row:
            return None
        return ProductArchitectureRevision.model_validate_json(row["payload"])

    def list_architecture_revisions(self, project_id: str) -> List[ProductArchitectureRevision]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM architecture_revisions WHERE project_id = ? ORDER BY revision_number ASC",
                (project_id,),
            ).fetchall()
        return [ProductArchitectureRevision.model_validate_json(r["payload"]) for r in rows]

    def _save_architecture(self, rev: ProductArchitectureRevision) -> ProductArchitectureRevision:
        rev.architecture_hash = rev.compute_hash()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO architecture_revisions
                    (id, project_id, revision_number, origin, architecture_hash, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rev.id,
                    rev.project_id,
                    rev.revision_number,
                    rev.origin.value,
                    rev.architecture_hash,
                    rev.model_dump_json(),
                    rev.created_at,
                ),
            )
        return rev

    def _detect_stale_bindings(self, root: Path, modules: Sequence[ModuleNode]) -> List[StaleBinding]:
        stale: List[StaleBinding] = []
        root_res = root.resolve()
        for m in modules:
            for rel in m.source_bindings:
                cand = (root_res / rel).resolve()
                if not str(cand).startswith(str(root_res)):
                    stale.append(StaleBinding(module_id=m.id, module_name=m.name, binding_path=rel, reason="path_escapes_project_root"))
                elif not cand.exists():
                    stale.append(StaleBinding(module_id=m.id, module_name=m.name, binding_path=rel, reason="target_path_missing"))
        return stale

    def discover_architecture(
        self,
        project_id: str,
        *,
        origin: MappingOrigin = MappingOrigin.AUTO,
    ) -> ProductArchitectureRevision:
        """Discover logical modules from manifests, crates, packages, and entry points while preserving user-locked mappings."""
        root = self._get_project_root(project_id)
        prior = self.get_latest_architecture(project_id)
        next_rev_num = (prior.revision_number + 1) if prior else 1

        # Use existing UTAVO discovery + onboarding engines (no duplicate engine!)
        onboard = inspect_project_for_onboarding(root)
        disc_engine = DiscoveryEngine()
        snap = disc_engine.analyze(root)

        languages = sorted({f.name for f in snap.findings if f.category.value == "language"})
        frameworks = sorted({f.name for f in snap.findings if f.category.value == "framework"})
        domains = sorted({s.domain for s in onboard.suggestions})
        categories = sorted({s.category for s in onboard.suggestions})

        # Distinguish product purpose from embedded internal components
        if onboard.ambiguous_or_insufficient or not categories:
            product_purpose = "unknown_or_ambiguous"
            uncertainty_notes = ["Insufficient or ambiguous concrete evidence for single product purpose."]
        else:
            top = onboard.suggestions[0]
            product_purpose = f"{top.domain}:{top.category}"
            uncertainty_notes = list(onboard.warnings)

        # Discover logical modules from Rust crates, Python src packages, apps/*, or top-level code dirs
        discovered: List[ModuleNode] = []
        crates_dir = root / "crates"
        if crates_dir.is_dir():
            for child in sorted(crates_dir.iterdir()):
                if child.is_dir() and (child / "Cargo.toml").is_file():
                    discovered.append(
                        ModuleNode(
                            id=f"mod-crate-{child.name}",
                            name=child.name,
                            description=f"Rust workspace crate `{child.name}`",
                            kind=ModuleKind.PACKAGE,
                            source_bindings=[f"crates/{child.name}"],
                            domains=domains or ["software"],
                            discovery_evidence=[f"Cargo.toml present at crates/{child.name}/Cargo.toml"],
                            confidence="high",
                            origin=origin,
                        )
                    )

        apps_dir = root / "apps"
        if apps_dir.is_dir():
            for child in sorted(apps_dir.iterdir()):
                if child.is_dir() and ((child / "package.json").is_file() or (child / "src-tauri").is_dir()):
                    discovered.append(
                        ModuleNode(
                            id=f"mod-app-{child.name}",
                            name=child.name,
                            description=f"Desktop/frontend application `{child.name}`",
                            kind=ModuleKind.PUBLIC_INTERFACE,
                            source_bindings=[f"apps/{child.name}"],
                            domains=domains or ["software"],
                            discovery_evidence=[f"App manifest found under apps/{child.name}"],
                            confidence="high",
                            origin=origin,
                        )
                    )

        _CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go", ".cs", ".java", ".c", ".cpp", ".cc", ".h", ".hpp"}
        _SKIP_DIRS = {
            "__pycache__", "node_modules", "target", "dist", "build", "bin", "obj",
            "docs", "doc", "tests", "test", "__tests__", "scripts", "data", "datasets",
            "logs", "evidence", "configs", "config", "assets", "outputs", "benchmarks",
            "packaging", "installer", "resources", "templates", "scratch", "storage_vault",
            "user_data", "tools", "vendor", "third_party", "vault", "out", ".next",
            "fixtures", "examples", "samples", "migrations", "stubs", "typings",
            "generated", "worktrees", "backups",
        }

        def _count_code_files(directory: Path, limit: int = 4) -> int:
            count = 0
            try:
                for p in directory.rglob("*"):
                    if any(part.startswith(".") or part in _SKIP_DIRS for part in p.relative_to(directory).parts[:-1]):
                        continue
                    if p.is_file() and p.suffix.lower() in _CODE_EXTS:
                        count += 1
                        if count >= limit:
                            return count
            except OSError:
                pass
            return count

        src_dir = root / "src"
        if src_dir.is_dir():
            for pkg in sorted(src_dir.iterdir()):
                if not pkg.is_dir() or pkg.name.startswith(".") or pkg.name.endswith(".egg-info") or pkg.name in _SKIP_DIRS:
                    continue
                if (pkg / "__init__.py").is_file():
                    sub_pkgs = [c for c in sorted(pkg.iterdir()) if c.is_dir() and (c / "__init__.py").is_file() and c.name not in _SKIP_DIRS]
                    if sub_pkgs and len(sub_pkgs) <= 14:
                        for sub in sub_pkgs:
                            discovered.append(
                                ModuleNode(
                                    id=f"mod-py-{pkg.name}-{sub.name}",
                                    name=f"{pkg.name}.{sub.name}",
                                    description=f"Python subsystem `{pkg.name}.{sub.name}`",
                                    kind=ModuleKind.SUBSYSTEM,
                                    source_bindings=[f"src/{pkg.name}/{sub.name}"],
                                    domains=domains or ["software"],
                                    discovery_evidence=[f"Python package __init__.py at src/{pkg.name}/{sub.name}"],
                                    confidence="high",
                                    origin=origin,
                                )
                            )
                    elif sub_pkgs:
                        # Large Python package (>14 subpackages): build hierarchical map separating major subsystems from leaf helpers
                        parent_id = f"mod-py-{pkg.name}"
                        major_subs = []
                        leaf_subs = []
                        for sub in sub_pkgs:
                            has_nested = any(c.is_dir() and (c / "__init__.py").is_file() for c in sub.iterdir())
                            py_count = sum(1 for _ in sub.rglob("*.py"))
                            if has_nested or py_count >= 10:
                                major_subs.append((sub, py_count, has_nested))
                            else:
                                leaf_subs.append((sub, py_count))
                        for sub, py_count, has_nested in major_subs:
                            ev = [f"Major Python subsystem at src/{pkg.name}/{sub.name} ({py_count} .py files)"]
                            if has_nested:
                                ev.append("Contains nested subpackages")
                            discovered.append(
                                ModuleNode(
                                    id=f"mod-py-{pkg.name}-{sub.name}",
                                    name=f"{pkg.name}.{sub.name}",
                                    description=f"Python subsystem `{pkg.name}.{sub.name}`",
                                    kind=ModuleKind.SUBSYSTEM,
                                    parent_module_id=parent_id,
                                    source_bindings=[f"src/{pkg.name}/{sub.name}"],
                                    domains=domains or ["software"],
                                    discovery_evidence=ev,
                                    confidence="high",
                                    origin=origin,
                                )
                            )
                        if leaf_subs:
                            discovered.append(
                                ModuleNode(
                                    id=f"mod-py-{pkg.name}-internal-components",
                                    name=f"{pkg.name}.internal_components",
                                    description=f"Grouped leaf implementation packages ({len(leaf_subs)} small packages under src/{pkg.name})",
                                    kind=ModuleKind.CROSS_CUTTING,
                                    parent_module_id=parent_id,
                                    source_bindings=[f"src/{pkg.name}/{s.name}" for s, _ in leaf_subs],
                                    domains=domains or ["software"],
                                    discovery_evidence=[f"Grouped {len(leaf_subs)} leaf Python packages (<10 files, no nested subpackages) to prevent over-fragmentation"],
                                    confidence="medium",
                                    uncertainty="Leaf packages grouped hierarchically; split or promote manually if distinct qualification boundaries are needed.",
                                    origin=origin,
                                )
                            )
                    else:
                        discovered.append(
                            ModuleNode(
                                id=f"mod-py-{pkg.name}",
                                name=pkg.name,
                                description=f"Python package `{pkg.name}`",
                                kind=ModuleKind.PACKAGE,
                                source_bindings=[f"src/{pkg.name}"],
                                domains=domains or ["software"],
                                discovery_evidence=[f"Python package __init__.py at src/{pkg.name}"],
                                confidence="high",
                                origin=origin,
                            )
                        )
                else:
                    # Non-Python src/* subsystem (TypeScript, JavaScript, C#/.NET, Go, C++, etc.)
                    csprojs = list(pkg.glob("*.csproj"))
                    if csprojs:
                        discovered.append(
                            ModuleNode(
                                id=f"mod-dotnet-{pkg.name.lower()}",
                                name=pkg.name,
                                description=f".NET project `{pkg.name}`",
                                kind=ModuleKind.PACKAGE,
                                source_bindings=[f"src/{pkg.name}"],
                                domains=domains or ["software"],
                                discovery_evidence=[f".NET project manifest {csprojs[0].name} at src/{pkg.name}"],
                                confidence="high",
                                origin=origin,
                            )
                        )
                    elif _count_code_files(pkg, limit=1) >= 1:
                        discovered.append(
                            ModuleNode(
                                id=f"mod-src-{pkg.name.lower()}",
                                name=pkg.name,
                                description=f"Source subsystem `src/{pkg.name}`",
                                kind=ModuleKind.SUBSYSTEM,
                                source_bindings=[f"src/{pkg.name}"],
                                domains=domains or ["software"],
                                discovery_evidence=[f"Source directory with code files at src/{pkg.name}"],
                                confidence="high",
                                origin=origin,
                            )
                        )

        # Fallback / complementary top-level service/package directories (e.g. packages/*, services/*, server/, Universal_Modder/)
        for container_name in ("packages", "services", "modules"):
            cdir = root / container_name
            if cdir.is_dir():
                for child in sorted(cdir.iterdir()):
                    if child.is_dir() and not child.name.startswith(".") and child.name not in _SKIP_DIRS:
                        if _count_code_files(child, limit=1) >= 1:
                            discovered.append(
                                ModuleNode(
                                    id=f"mod-{container_name}-{child.name.lower()}",
                                    name=child.name,
                                    description=f"{container_name.rstrip('s').title()} `{child.name}`",
                                    kind=ModuleKind.PACKAGE,
                                    source_bindings=[f"{container_name}/{child.name}"],
                                    domains=domains or ["software"],
                                    discovery_evidence=[f"Code directory at {container_name}/{child.name}"],
                                    confidence="high",
                                    origin=origin,
                                )
                            )

        if not discovered:
            for child in sorted(root.iterdir()):
                if not child.is_dir() or child.name.startswith(".") or child.name.lower() in _SKIP_DIRS:
                    continue
                if (child / "__init__.py").is_file() or (child / "package.json").is_file() or (child / "Cargo.toml").is_file() or list(child.glob("*.csproj")) or _count_code_files(child, limit=2) >= 2:
                    discovered.append(
                        ModuleNode(
                            id=f"mod-top-{child.name.lower()}",
                            name=child.name,
                            description=f"Top-level module `{child.name}`",
                            kind=ModuleKind.SUBSYSTEM,
                            source_bindings=[child.name],
                            domains=domains or ["software"],
                            discovery_evidence=[f"Top-level source directory `{child.name}`"],
                            confidence="medium",
                            origin=origin,
                        )
                    )

        # Preserve user-locked / manual modules during rediscovery and surface conflicts
        conflicts: List[ArchitectureConflict] = []
        merged: Dict[str, ModuleNode] = {}
        if prior:
            for pm in prior.modules:
                if pm.user_locked or pm.origin in (MappingOrigin.MANUAL, MappingOrigin.ASSISTED):
                    merged[pm.id] = pm.model_copy(deep=True)

        for dm in discovered:
            if dm.id in merged:
                existing = merged[dm.id]
                if existing.name != dm.name:
                    conflicts.append(
                        ArchitectureConflict(
                            module_id=dm.id,
                            field="name",
                            manual_value=existing.name,
                            discovered_value=dm.name,
                            message=f"Preserved user-authored name '{existing.name}' over discovered '{dm.name}'.",
                        )
                    )
                if sorted(existing.source_bindings) != sorted(dm.source_bindings):
                    conflicts.append(
                        ArchitectureConflict(
                            module_id=dm.id,
                            field="source_bindings",
                            manual_value=existing.source_bindings,
                            discovered_value=dm.source_bindings,
                            message="Preserved user-authored source bindings over rediscovered paths.",
                        )
                    )
            else:
                merged[dm.id] = dm

        modules = list(merged.values())
        stale = self._detect_stale_bindings(root, modules)
        data_stores = [
            str(getattr(c, "component_type", c))
            for c in onboard.internal_components
            if "db" in str(getattr(c, "component_type", c)).lower()
            or "sqlite" in str(getattr(c, "component_type", c)).lower()
        ]
        rev = ProductArchitectureRevision(
            project_id=project_id,
            revision_number=next_rev_num,
            origin=origin,
            product_purpose=product_purpose,
            languages=languages,
            frameworks=frameworks,
            domains=domains,
            interface_types=categories,
            entry_points=[str(getattr(b, "target", b)) for b in onboard.candidate_bindings],
            data_stores=sorted(set(data_stores)),
            unsupported_capabilities=list(onboard.unsupported_detected_categories),
            uncertainty_notes=uncertainty_notes,
            whole_product_requirement_ids=prior.whole_product_requirement_ids if prior else [],
            modules=modules,
            conflicts=conflicts,
            stale_bindings=stale,
        )
        return self._save_architecture(rev)

    def _mutate_architecture(
        self,
        project_id: str,
        origin: MappingOrigin,
        mutator,
    ) -> ProductArchitectureRevision:
        root = self._get_project_root(project_id)
        prior = self.get_latest_architecture(project_id)
        if prior is None:
            prior = ProductArchitectureRevision(project_id=project_id, revision_number=0, origin=origin)
        nxt = prior.model_copy(deep=True)
        nxt.id = f"arch-{stable_hash([project_id, prior.revision_number + 1, _utc_now_iso()])[:12]}"
        nxt.revision_number = prior.revision_number + 1
        nxt.origin = origin
        nxt.created_at = _utc_now_iso()
        mutator(nxt)
        nxt.stale_bindings = self._detect_stale_bindings(root, nxt.modules)
        return self._save_architecture(nxt)

    def create_module(self, project_id: str, module: ModuleNode) -> ProductArchitectureRevision:
        module.origin = MappingOrigin.MANUAL
        module.user_locked = True

        def _add(rev: ProductArchitectureRevision) -> None:
            if any(m.id == module.id for m in rev.modules):
                raise ValueError(f"Module ID already exists: {module.id}")
            rev.modules.append(module)

        return self._mutate_architecture(project_id, MappingOrigin.MANUAL, _add)

    def rename_module(self, project_id: str, module_id: str, new_name: str) -> ProductArchitectureRevision:
        def _ren(rev: ProductArchitectureRevision) -> None:
            for m in rev.modules:
                if m.id == module_id:
                    m.name = new_name
                    m.user_locked = True
                    m.origin = MappingOrigin.MANUAL
                    return
            raise ValueError(f"Module not found: {module_id}")

        return self._mutate_architecture(project_id, MappingOrigin.MANUAL, _ren)

    def merge_modules(self, project_id: str, source_ids: Sequence[str], target_name: str) -> ProductArchitectureRevision:
        if len(source_ids) < 2:
            raise ValueError("merge_modules requires at least 2 module IDs.")

        def _merge(rev: ProductArchitectureRevision) -> None:
            src_set = set(source_ids)
            to_merge = [m for m in rev.modules if m.id in src_set]
            if len(to_merge) != len(src_set):
                raise ValueError("One or more source module IDs not found.")
            merged = ModuleNode(
                name=target_name,
                description="Merged module: " + ", ".join(m.name for m in to_merge),
                kind=to_merge[0].kind,
                source_bindings=sorted({b for m in to_merge for b in m.source_bindings}),
                interface_bindings=sorted({b for m in to_merge for b in m.interface_bindings}),
                dependencies=sorted({d for m in to_merge for d in m.dependencies if d not in src_set}),
                domains=sorted({d for m in to_merge for d in m.domains}),
                requirement_ids=sorted({r for m in to_merge for r in m.requirement_ids}),
                test_ids=sorted({t for m in to_merge for t in m.test_ids}),
                origin=MappingOrigin.MANUAL,
                user_locked=True,
            )
            rev.modules = [m for m in rev.modules if m.id not in src_set] + [merged]

        return self._mutate_architecture(project_id, MappingOrigin.MANUAL, _merge)

    def split_module(
        self,
        project_id: str,
        module_id: str,
        new_modules: Sequence[ModuleNode],
    ) -> ProductArchitectureRevision:
        if len(new_modules) < 2:
            raise ValueError("split_module requires at least 2 replacement modules.")

        def _split(rev: ProductArchitectureRevision) -> None:
            if not any(m.id == module_id for m in rev.modules):
                raise ValueError(f"Module not found: {module_id}")
            kept = [m for m in rev.modules if m.id != module_id]
            for nm in new_modules:
                nm.origin = MappingOrigin.MANUAL
                nm.user_locked = True
                kept.append(nm)
            rev.modules = kept

        return self._mutate_architecture(project_id, MappingOrigin.MANUAL, _split)

    def remove_module(self, project_id: str, module_id: str) -> ProductArchitectureRevision:
        def _rem(rev: ProductArchitectureRevision) -> None:
            before = len(rev.modules)
            rev.modules = [m for m in rev.modules if m.id != module_id]
            if len(rev.modules) == before:
                raise ValueError(f"Module not found: {module_id}")

        return self._mutate_architecture(project_id, MappingOrigin.MANUAL, _rem)

    def import_architecture(self, project_id: str, modules: Sequence[ModuleNode], product_purpose: str = "imported") -> ProductArchitectureRevision:
        def _imp(rev: ProductArchitectureRevision) -> None:
            rev.product_purpose = product_purpose
            rev.modules = [m.model_copy(update={"origin": MappingOrigin.IMPORTED, "user_locked": True}) for m in modules]

        return self._mutate_architecture(project_id, MappingOrigin.IMPORTED, _imp)

    # ------------------------------------------------------------------
    # PHASE 6 & 7: Custom Test CRUD, Compatibility & Trust Validation, Approval
    # ------------------------------------------------------------------

    def create_custom_test(self, spec: CustomTestSpec) -> CustomTestSpec:
        self._get_project_root(spec.project_id)
        spec.spec_hash = spec.compute_spec_hash()
        spec.approval_state = ApprovalState.DRAFT
        spec.approval_binding_hash = None
        now = _utc_now_iso()
        spec.created_at = now
        spec.updated_at = now
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO custom_tests
                    (id, project_id, name, version, spec_hash, approval_state, approval_binding_hash, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    spec.id,
                    spec.project_id,
                    spec.name,
                    spec.version,
                    spec.spec_hash,
                    spec.approval_state.value,
                    spec.approval_binding_hash,
                    spec.model_dump_json(),
                    spec.created_at,
                    spec.updated_at,
                ),
            )
        return spec

    def get_custom_test(self, test_id: str) -> Optional[CustomTestSpec]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT payload FROM custom_tests WHERE id = ?", (test_id,)).fetchone()
        return CustomTestSpec.model_validate_json(row["payload"]) if row else None

    def list_custom_tests(self, project_id: str) -> List[CustomTestSpec]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM custom_tests WHERE project_id = ? ORDER BY name ASC",
                (project_id,),
            ).fetchall()
        return [CustomTestSpec.model_validate_json(r["payload"]) for r in rows]

    def update_custom_test(self, spec: CustomTestSpec) -> CustomTestSpec:
        existing = self.get_custom_test(spec.id)
        if existing is None:
            raise ValueError(f"Custom test not found: {spec.id}")
        spec.spec_hash = spec.compute_spec_hash()
        # Any change to spec invalidates prior approval!
        if existing.spec_hash != spec.spec_hash and existing.approval_state == ApprovalState.APPROVED:
            spec.approval_state = ApprovalState.INVALIDATED
            spec.approval_binding_hash = None
        spec.updated_at = _utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE custom_tests
                SET name=?, version=?, spec_hash=?, approval_state=?, approval_binding_hash=?, payload=?, updated_at=?
                WHERE id=?
                """,
                (
                    spec.name,
                    spec.version,
                    spec.spec_hash,
                    spec.approval_state.value,
                    spec.approval_binding_hash,
                    spec.model_dump_json(),
                    spec.updated_at,
                    spec.id,
                ),
            )
        return spec

    def delete_custom_test(self, test_id: str) -> bool:
        with self.db.connect() as conn:
            cur = conn.execute("DELETE FROM custom_tests WHERE id = ?", (test_id,))
            return cur.rowcount > 0

    def validate_custom_test(self, test_id: str) -> TestCompatibilityReport:
        """Phase 7 compatibility, safety, and trust validation gate. Valid != Approved."""
        spec = self.get_custom_test(test_id)
        if spec is None:
            raise ValueError(f"Custom test not found: {test_id}")
        root = self._get_project_root(spec.project_id)
        arch = self.get_latest_architecture(spec.project_id)

        statuses: List[CompatibilityStatus] = [CompatibilityStatus.STRUCTURALLY_VALID]
        issues: List[str] = []
        warnings: List[str] = []

        # 1. Prevent overriding mandatory central requirements
        if spec.overrides_mandatory_central_requirement:
            statuses.append(CompatibilityStatus.BLOCKED)
            issues.append("Custom tests may never override mandatory central catalog requirements.")

        # 2. Target existence & module binding verification
        if not root.is_dir():
            statuses.append(CompatibilityStatus.INCOMPATIBLE)
            issues.append(f"Target project root does not exist: {root}")

        if spec.target_scope == "module":
            if not spec.module_ids:
                statuses.append(CompatibilityStatus.INCOMPATIBLE)
                issues.append("Module-scoped test must specify at least one module_id.")
            elif arch is not None:
                known_ids = {m.id for m in arch.modules}
                missing_mods = [mid for mid in spec.module_ids if mid not in known_ids]
                if missing_mods:
                    statuses.append(CompatibilityStatus.INCOMPATIBLE)
                    issues.append(f"Unknown module bindings: {missing_mods}")

        # 3. Expected observation contract
        if not spec.expected_observations and spec.test_type != CustomTestType.MANUAL_PROCEDURE:
            statuses.append(CompatibilityStatus.INCOMPATIBLE)
            issues.append("Non-manual test must declare expected_observations.")

        # 4. Safety & path-escape checks on command/script and inputs
        cmd_text = spec.command_or_script or ""
        for pat in _UNSAFE_SHELL_PATTERNS:
            if pat.search(cmd_text):
                statuses.append(CompatibilityStatus.UNSAFE)
                issues.append(f"Command/script matched forbidden destructive or system-path pattern: {pat.pattern}")
        if ".." in cmd_text.replace("...", ""):
            statuses.append(CompatibilityStatus.UNSAFE)
            issues.append("Command/script contains parent directory traversal ('..').")
        if re.search(r"(&&|\|\||;|\||`|\$\()", cmd_text):
            statuses.append(CompatibilityStatus.UNSAFE)
            issues.append("Command/script contains shell chaining or command-substitution metacharacters.")
        if spec.execution_policy.allow_network_loopback_only and _EXTERNAL_URL_PATTERN.search(cmd_text):
            statuses.append(CompatibilityStatus.UNSAFE)
            issues.append("External non-loopback URL detected while allow_network_loopback_only=True.")

        # 5. Executable scripts carry explicit non-sandboxed warning
        if spec.test_type == CustomTestType.EXECUTABLE_SCRIPT:
            warnings.append(
                "Executable custom script runs with ULVO process supervision (not an OS/VM security sandbox); explicit operator approval required."
            )

        # 6. Independent evaluator verification distinction
        evidence_distinction = (
            "target_authored_native_evidence"
            if spec.evaluation_method == "target_native_adapter"
            else "independent_utavo_qualification"
        )
        if spec.evaluation_method == "independent_evaluator" and not spec.evaluator_independently_verified:
            statuses.append(CompatibilityStatus.EVALUATOR_NOT_INDEPENDENTLY_VERIFIED)
            warnings.append("Independent evaluator has not yet passed positive+defective control self-verification.")

        blocking = {CompatibilityStatus.INCOMPATIBLE, CompatibilityStatus.BLOCKED, CompatibilityStatus.UNSAFE, CompatibilityStatus.UNSUPPORTED}
        ready = not any(s in blocking for s in statuses)
        if ready:
            statuses.append(CompatibilityStatus.COMPATIBLE)
            statuses.append(CompatibilityStatus.READY_FOR_APPROVAL)

        return TestCompatibilityReport(
            test_id=spec.id,
            project_id=spec.project_id,
            statuses=statuses,
            ready_for_approval=ready,
            issues=issues,
            warnings=warnings,
            evidence_distinction=evidence_distinction,
        )

    def _compute_source_identity(self, root: Path) -> str:
        git_head = root / ".git" / "HEAD"
        if git_head.is_file():
            try:
                head_txt = git_head.read_text(encoding="utf-8", errors="ignore").strip()
                if head_txt.startswith("ref: "):
                    ref_path = root / ".git" / head_txt[5:].strip()
                    if ref_path.is_file():
                        return f"git:{ref_path.read_text(encoding='utf-8', errors='ignore').strip()[:16]}"
                elif head_txt:
                    return f"git:{head_txt[:16]}"
            except OSError:
                pass
        return f"root:{stable_hash(str(root.resolve()))[:16]}"

    def _compute_approval_binding(self, spec: CustomTestSpec, project_id: str) -> str:
        root = self._get_project_root(project_id)
        arch = self.get_latest_architecture(project_id)
        policy = self.get_automation_policy(project_id)
        return stable_hash({
            "project_id": project_id,
            "source_identity": self._compute_source_identity(root),
            "spec_hash": spec.compute_spec_hash(),
            "target_root": str(root.resolve()),
            "architecture_hash": arch.architecture_hash if arch else "none",
            "policy_hash": policy.policy_hash,
        })

    def approve_custom_test(self, test_id: str, *, approved_by: str) -> CustomTestSpec:
        report = self.validate_custom_test(test_id)
        if not report.ready_for_approval:
            raise ValueError(f"Cannot approve test {test_id}: {report.issues}")
        spec = self.get_custom_test(test_id)
        assert spec is not None
        spec.approval_state = ApprovalState.APPROVED
        spec.approved_by = approved_by
        spec.approved_at = _utc_now_iso()
        spec.approval_binding_hash = self._compute_approval_binding(spec, spec.project_id)
        return self.update_custom_test(spec)

    def is_approval_valid(self, test_id: str) -> Dict[str, Any]:
        spec = self.get_custom_test(test_id)
        if spec is None:
            return {"valid": False, "reason": "not_found"}
        if spec.approval_state != ApprovalState.APPROVED or not spec.approval_binding_hash:
            return {"valid": False, "reason": f"state_is_{spec.approval_state.value}"}
        expected = self._compute_approval_binding(spec, spec.project_id)
        if expected != spec.approval_binding_hash:
            return {"valid": False, "reason": "approval_invalidated_by_spec_architecture_or_policy_change"}
        return {"valid": True, "reason": "binding_verified"}

    # ------------------------------------------------------------------
    # PHASE 8: Flexible Testing Scope
    # ------------------------------------------------------------------

    def resolve_scoped_plan(
        self,
        project_id: str,
        scope_kind: ScopeKind | str,
        *,
        module_ids: Sequence[str] = (),
        requirement_ids: Sequence[str] = (),
        test_ids: Sequence[str] = (),
    ) -> ScopedPlanProposal:
        scope_kind = normalize_scope_kind(scope_kind)
        arch = self.get_latest_architecture(project_id)
        all_mods = {m.id: m for m in (arch.modules if arch else [])}

        if scope_kind == ScopeKind.WHOLE_PRODUCT:
            selected_mods = list(all_mods.keys())
        elif scope_kind in (ScopeKind.SINGLE_MODULE, ScopeKind.SELECTED_MODULES, ScopeKind.CROSS_MODULE_INTEGRATION):
            selected_mods = [m for m in module_ids if m in all_mods]
        else:
            selected_mods = list(module_ids) if module_ids else list(all_mods.keys())

        # Suggest prerequisite modules from dependency graph
        prereqs: List[str] = []
        for mid in selected_mods:
            m = all_mods.get(mid)
            if m:
                for dep in m.dependencies:
                    if dep in all_mods and dep not in selected_mods and dep not in prereqs:
                        prereqs.append(dep)

        untested = [mid for mid in all_mods if mid not in selected_mods and mid not in prereqs]
        mandatory_reqs = list(arch.whole_product_requirement_ids) if arch else []
        for mid in selected_mods:
            m = all_mods.get(mid)
            if m:
                for rid in m.requirement_ids:
                    if rid not in mandatory_reqs:
                        mandatory_reqs.append(rid)
        for rid in requirement_ids:
            if rid not in mandatory_reqs:
                mandatory_reqs.append(rid)

        custom_tests = self.list_custom_tests(project_id)
        matched_tests = list(test_ids)
        for ct in custom_tests:
            if ct.id in matched_tests:
                continue
            if scope_kind == ScopeKind.WHOLE_PRODUCT or any(m in selected_mods for m in ct.module_ids):
                matched_tests.append(ct.id)

        prop = ScopedPlanProposal(
            project_id=project_id,
            architecture_revision_id=arch.id if arch else None,
            scope_kind=scope_kind,
            selected_module_ids=selected_mods,
            suggested_prerequisite_module_ids=prereqs,
            untested_module_ids=untested,
            unsupported_areas=list(arch.unsupported_capabilities) if arch else [],
            mandatory_requirement_ids=mandatory_reqs,
            selected_test_ids=matched_tests,
            module_pass_implies_whole_product_pass=(scope_kind == ScopeKind.WHOLE_PRODUCT and not untested),
        )
        prop.plan_hash = stable_hash(prop.model_dump(mode="json", exclude={"plan_id", "plan_hash", "created_at"}))
        return prop

    # ------------------------------------------------------------------
    # PHASE 9: Configurable Automation Policy & Audit Log
    # ------------------------------------------------------------------

    def get_automation_policy(self, project_id: str) -> AutomationPolicy:
        with self.db.connect() as conn:
            row = conn.execute("SELECT payload FROM automation_policies WHERE project_id = ?", (project_id,)).fetchone()
        if row:
            return AutomationPolicy.model_validate_json(row["payload"])
        default_pol = AutomationPolicy(
            project_id=project_id,
            preset=AutomationPreset.ASSISTED,
            permissions=_PRESET_PERMISSIONS[AutomationPreset.ASSISTED].model_copy(),
        )
        default_pol.policy_hash = default_pol.compute_hash()
        return default_pol

    def set_automation_policy(
        self,
        project_id: str,
        preset: AutomationPreset,
        *,
        overrides: Optional[Dict[str, bool]] = None,
        preapproved_scope_kinds: Sequence[ScopeKind] = (),
    ) -> AutomationPolicy:
        self._get_project_root(project_id)
        perms = _PRESET_PERMISSIONS[preset].model_copy()
        if overrides:
            for k, v in overrides.items():
                if k in ("allow_target_source_mutation", "allow_unrestricted_host_mutation"):
                    if v:
                        raise PermissionError(f"Safety invariant: '{k}' cannot be enabled by automation policy.")
                    continue
                if hasattr(perms, k):
                    setattr(perms, k, bool(v))
        pol = AutomationPolicy(
            project_id=project_id,
            preset=preset,
            permissions=perms,
            preapproved_scope_kinds=list(preapproved_scope_kinds),
            updated_at=_utc_now_iso(),
        )
        pol.policy_hash = pol.compute_hash()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO automation_policies (project_id, preset, policy_hash, payload, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    preset=excluded.preset, policy_hash=excluded.policy_hash,
                    payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (project_id, pol.preset.value, pol.policy_hash, pol.model_dump_json(), pol.updated_at),
            )
        return pol

    def evaluate_automation_action(
        self,
        project_id: str,
        action: str,
        *,
        origin: str = "agent",
        scope_kind: Optional[ScopeKind] = None,
    ) -> AutomationDecisionRecord:
        pol = self.get_automation_policy(project_id)
        if action in ("modify_target_source", "unrestricted_host_mutation"):
            rec = AutomationDecisionRecord(
                project_id=project_id,
                action=action,
                origin=origin,
                allowed=False,
                requires_approval=True,
                reason="Hard safety boundary: UTAVO never automatically mutates target source code or host services.",
                policy_hash=pol.policy_hash,
            )
        else:
            perm_val = getattr(pol.permissions, action, None)
            if perm_val is None:
                rec = AutomationDecisionRecord(
                    project_id=project_id,
                    action=action,
                    origin=origin,
                    allowed=False,
                    requires_approval=True,
                    reason=f"Unknown automation action '{action}'; denied by default.",
                    policy_hash=pol.policy_hash,
                )
            elif action == "auto_execute_approved" and perm_val:
                in_scope = scope_kind is not None and scope_kind in pol.preapproved_scope_kinds
                rec = AutomationDecisionRecord(
                    project_id=project_id,
                    action=action,
                    origin=origin,
                    allowed=in_scope,
                    requires_approval=not in_scope,
                    reason=(
                        f"Permitted within preapproved scope '{scope_kind.value}'."
                        if in_scope
                        else "Automatic execution requires an explicitly preapproved scope."
                    ),
                    policy_hash=pol.policy_hash,
                )
            else:
                rec = AutomationDecisionRecord(
                    project_id=project_id,
                    action=action,
                    origin=origin,
                    allowed=bool(perm_val),
                    requires_approval=not bool(perm_val),
                    reason=f"Policy preset '{pol.preset.value}' sets {action}={bool(perm_val)}.",
                    policy_hash=pol.policy_hash,
                )

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO automation_decisions
                    (id, project_id, action, origin, allowed, requires_approval, reason, policy_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.project_id,
                    rec.action,
                    rec.origin,
                    1 if rec.allowed else 0,
                    1 if rec.requires_approval else 0,
                    rec.reason,
                    rec.policy_hash,
                    rec.created_at,
                ),
            )
        return rec

    def list_automation_decisions(self, project_id: str) -> List[AutomationDecisionRecord]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM automation_decisions WHERE project_id = ? ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
        return [
            AutomationDecisionRecord(
                id=r["id"],
                project_id=r["project_id"],
                action=r["action"],
                origin=r["origin"],
                allowed=bool(r["allowed"]),
                requires_approval=bool(r["requires_approval"]),
                reason=r["reason"],
                policy_hash=r["policy_hash"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # PHASE 12: Evidence-Backed Improvement Backlog
    # ------------------------------------------------------------------

    def generate_improvement_backlog(self, project_id: str) -> List[ImprovementBacklogItem]:
        items: List[ImprovementBacklogItem] = []
        arch = self.get_latest_architecture(project_id)
        if arch:
            for sb in arch.stale_bindings:
                items.append(
                    ImprovementBacklogItem(
                        kind=BacklogItemKind.CONFIRMED_DEFECT,
                        severity="medium",
                        title=f"Stale source binding on module '{sb.module_name}'",
                        detail=f"Path '{sb.binding_path}' failed validation: {sb.reason}.",
                        module_ids=[sb.module_id],
                        evidence_refs=[arch.id],
                    )
                )
            for m in arch.modules:
                if not m.test_ids:
                    items.append(
                        ImprovementBacklogItem(
                            kind=BacklogItemKind.MISSING_TEST,
                            severity="medium",
                            title=f"Module '{m.name}' has no bound tests",
                            detail=f"Mapped module '{m.name}' ({m.kind.value}) currently has 0 associated tests.",
                            module_ids=[m.id],
                            evidence_refs=[arch.id],
                            suggested_retest=f"utavo workbench scope-plan {project_id} --scope single_module --module {m.id}",
                        )
                    )
            for uc in arch.unsupported_capabilities:
                items.append(
                    ImprovementBacklogItem(
                        kind=BacklogItemKind.UNSUPPORTED_FUNCTIONALITY,
                        severity="info",
                        title=f"Unsupported detected capability: {uc}",
                        detail="UTAVO detected signals for an unsupported category; no false qualification verdict was issued.",
                        evidence_refs=[arch.id],
                    )
                )

        # Include any invalidated or unapproved custom tests
        for ct in self.list_custom_tests(project_id):
            if ct.approval_state == ApprovalState.INVALIDATED:
                items.append(
                    ImprovementBacklogItem(
                        kind=BacklogItemKind.SUSPECTED_DEFECT,
                        severity="high",
                        title=f"Custom test '{ct.name}' approval invalidated",
                        detail="Test spec, architecture, or policy changed since approval; re-validate and re-approve before execution.",
                        module_ids=list(ct.module_ids),
                        test_ids=[ct.id],
                    )
                )

        # Include failed qualification runs from existing qualification_runs table
        with self.db.connect() as conn:
            qrows = conn.execute(
                "SELECT id, verdict, notes FROM qualification_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 5",
                (project_id,),
            ).fetchall()
        for qr in qrows:
            if str(qr["verdict"]).upper() in ("FAILED", "REJECTED", "ERROR"):
                items.append(
                    ImprovementBacklogItem(
                        kind=BacklogItemKind.CONFIRMED_DEFECT,
                        severity="high",
                        title=f"Qualification run {qr['id']} ended with verdict {qr['verdict']}",
                        detail=str(qr["notes"] or "Inspect run evidence for failed mandatory requirements."),
                        evidence_refs=[str(qr["id"])],
                    )
                )
        return items

    # ------------------------------------------------------------------
    # PHASE 12: Operational Custom-Test & Scoped Modular Plan Execution
    # ------------------------------------------------------------------

    def _persist_workbench_run(self, record: Dict[str, Any]) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO workbench_runs (
                    run_id, run_kind, project_id, source_identity, architecture_revision_id,
                    test_id, approval_binding_hash, plan_hash, scope_kind, runtime_identity,
                    verdict, cleanup_outcome, duration_ms, payload, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["run_id"],
                    record["run_kind"],
                    record["project_id"],
                    record.get("source_identity"),
                    record.get("architecture_revision_id"),
                    record.get("test_id"),
                    record.get("approval_binding_hash"),
                    record.get("plan_hash"),
                    record.get("scope_kind"),
                    record.get("runtime_identity"),
                    record["verdict"],
                    record.get("cleanup_outcome"),
                    float(record.get("duration_ms", 0.0)),
                    json.dumps(record, default=str),
                    record.get("executed_at") or _utc_now_iso(),
                ),
            )

    def get_workbench_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT payload FROM workbench_runs WHERE run_id = ?", (run_id,)).fetchone()
            return json.loads(row["payload"]) if row else None

    def list_workbench_runs(self, project_id: str, *, limit: int = 50) -> List[Dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM workbench_runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                (project_id, max(1, min(int(limit), 200))),
            ).fetchall()
            return [json.loads(r["payload"]) for r in rows]

    def compare_workbench_runs(self, run_id_a: str, run_id_b: str) -> Dict[str, Any]:
        a = self.get_workbench_run(run_id_a)
        b = self.get_workbench_run(run_id_b)
        if a is None or b is None:
            raise ValueError(f"Cannot compare runs: missing run(s) ({run_id_a}, {run_id_b})")
        return {
            "run_id_a": run_id_a,
            "run_id_b": run_id_b,
            "project_id": a.get("project_id"),
            "verdict_a": a.get("verdict") or a.get("overall_verdict"),
            "verdict_b": b.get("verdict") or b.get("overall_verdict"),
            "verdict_changed": (a.get("verdict") or a.get("overall_verdict")) != (b.get("verdict") or b.get("overall_verdict")),
            "duration_ms_a": a.get("duration_ms"),
            "duration_ms_b": b.get("duration_ms"),
            "source_identity_a": a.get("source_identity"),
            "source_identity_b": b.get("source_identity"),
            "plan_hash_a": a.get("plan_hash"),
            "plan_hash_b": b.get("plan_hash"),
        }

    def _resolve_ulvo_binary(self) -> Optional[Path]:
        for env_key in ("UTAVO_CANDIDATE_ULVO", "UTAVO_REAL_ULVO"):
            v = os.environ.get(env_key)
            if v and Path(v).is_file():
                return Path(v)
        found = shutil.which("ulvo")
        return Path(found) if found else None

    def _evaluate_custom_test_observations(
        self,
        spec: CustomTestSpec,
        *,
        stdout: str,
        stderr: str,
        exit_code: Optional[int],
        root: Path,
    ) -> Dict[str, Any]:
        """Independent evaluator: never trusts exit_code==0 or self-reported passing JSON alone."""
        obs = spec.expected_observations if isinstance(spec.expected_observations, dict) else {}
        assertions: List[Dict[str, Any]] = []

        negative_control = bool(obs.get("negative_control", False))
        if "expected_exit_code" in obs:
            exp_ec = obs["expected_exit_code"]
            ok = (exit_code in exp_ec) if isinstance(exp_ec, list) else (exit_code == int(exp_ec))
            assertions.append({"name": "expected_exit_code", "passed": ok, "expected": exp_ec, "actual": exit_code})
        elif negative_control:
            ok = exit_code is not None and exit_code != 0
            assertions.append({"name": "negative_control_nonzero_exit", "passed": ok, "expected": "!= 0", "actual": exit_code})
        else:
            ok = exit_code == 0
            assertions.append({"name": "default_exit_code_zero", "passed": ok, "expected": 0, "actual": exit_code})

        for key, stream, negate in (
            ("stdout_contains", stdout, False),
            ("stdout_not_contains", stdout, True),
            ("stderr_contains", stderr, False),
            ("stderr_not_contains", stderr, True),
        ):
            val = obs.get(key)
            if val is None:
                continue
            needles = [val] if isinstance(val, str) else list(val)
            for needle in needles:
                present = str(needle) in stream
                ok = (not present) if negate else present
                assertions.append({"name": key, "passed": ok, "expected": needle, "actual_matched": present})

        if obs.get("stdout_regex"):
            pat = str(obs["stdout_regex"])
            matched = bool(re.search(pat, stdout, re.MULTILINE))
            assertions.append({"name": "stdout_regex", "passed": matched, "expected": pat, "actual_matched": matched})

        json_assertions = obs.get("json_assertions")
        parsed_json: Any = None
        json_parse_err: Optional[str] = None
        if json_assertions or obs.get("numeric_assertions"):
            try:
                parsed_json = json.loads(stdout.strip())
            except Exception as exc:
                json_parse_err = str(exc)

        def _get_json_path(obj: Any, dotted: str) -> Tuple[bool, Any]:
            cur = obj
            for part in dotted.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return False, None
            return True, cur

        if isinstance(json_assertions, dict):
            if json_parse_err is not None:
                assertions.append({"name": "json_parse", "passed": False, "expected": "valid JSON", "actual": json_parse_err})
            else:
                for dotted, expected_val in json_assertions.items():
                    found, actual_val = _get_json_path(parsed_json, dotted)
                    assertions.append({
                        "name": f"json:{dotted}",
                        "passed": found and actual_val == expected_val,
                        "expected": expected_val,
                        "actual": actual_val if found else "<missing>",
                    })

        numeric_assertions = obs.get("numeric_assertions")
        if isinstance(numeric_assertions, list):
            for idx_n, na in enumerate(numeric_assertions):
                if not isinstance(na, dict):
                    continue
                path_key = na.get("path")
                actual_num: Optional[float] = None
                if path_key and json_parse_err is None:
                    found, raw_v = _get_json_path(parsed_json, str(path_key))
                    if found and isinstance(raw_v, (int, float)) and not isinstance(raw_v, bool):
                        actual_num = float(raw_v)
                elif na.get("regex"):
                    m = re.search(str(na["regex"]), stdout)
                    if m:
                        try:
                            actual_num = float(m.group(1))
                        except Exception:
                            actual_num = None
                ok = actual_num is not None
                if ok and "expected" in na:
                    exp_v = float(na["expected"])
                    abs_tol = float(na.get("abs_tol", 1e-6))
                    rel_tol = float(na.get("rel_tol", 0.0))
                    tol = max(abs_tol, abs(exp_v) * rel_tol)
                    ok = abs(actual_num - exp_v) <= tol
                if ok and "min" in na:
                    ok = actual_num >= float(na["min"])
                if ok and "max" in na:
                    ok = actual_num <= float(na["max"])
                assertions.append({
                    "name": f"numeric:{path_key or na.get('regex') or idx_n}",
                    "passed": ok,
                    "expected": {k: v for k, v in na.items() if k in ("expected", "abs_tol", "rel_tol", "min", "max")},
                    "actual": actual_num,
                })

        req_artifacts = obs.get("required_artifacts")
        if isinstance(req_artifacts, list):
            resolved_root = root.resolve()
            for item in req_artifacts:
                art = {"path": item} if isinstance(item, str) else dict(item)
                rel_p = str(art.get("path", ""))
                cand = (resolved_root / rel_p).resolve()
                if not cand.is_relative_to(resolved_root):
                    assertions.append({"name": f"artifact:{rel_p}", "passed": False, "expected": "contained_in_root", "actual": "path_escape"})
                    continue
                if not cand.exists() or not cand.is_file():
                    assertions.append({"name": f"artifact:{rel_p}", "passed": False, "expected": "file_exists", "actual": "missing"})
                    continue
                ok = True
                detail: Dict[str, Any] = {"bytes": cand.stat().st_size}
                if "min_bytes" in art and cand.stat().st_size < int(art["min_bytes"]):
                    ok = False
                if "sha256" in art:
                    actual_sha = hashlib.sha256(cand.read_bytes()).hexdigest()
                    detail["sha256"] = actual_sha
                    if actual_sha.lower() != str(art["sha256"]).lower():
                        ok = False
                if "contains" in art:
                    body = cand.read_text(encoding="utf-8", errors="replace")
                    if str(art["contains"]) not in body:
                        ok = False
                assertions.append({"name": f"artifact:{rel_p}", "passed": ok, "expected": art, "actual": detail})

        all_passed = all(a["passed"] for a in assertions) if assertions else (exit_code == 0)
        return {
            "execution_succeeded": exit_code is not None,
            "requirements_satisfied": all_passed,
            "assertions": assertions,
            "passed_assertions": sum(1 for a in assertions if a["passed"]),
            "failed_assertions": sum(1 for a in assertions if not a["passed"]),
        }

    def execute_custom_test(
        self,
        project_id: str,
        test_id: str,
        *,
        timeout_seconds: int = 60,
        automatic: bool = False,
        explicit_authorization: bool = False,
    ) -> Dict[str, Any]:
        """Execute a validated, approved custom test via authoritative ULVO / bounded process control + independent evaluation."""
        run_id = f"wbrun-{uuid4().hex[:12]}"
        root = self._get_project_root(project_id).resolve()
        source_identity = self._compute_source_identity(root)
        arch = self.get_latest_architecture(project_id)
        spec = self.get_custom_test(test_id)
        if spec is None or spec.project_id != project_id:
            raise ValueError(f"Custom test '{test_id}' not found for project '{project_id}'.")

        def _finalize(payload: Dict[str, Any]) -> Dict[str, Any]:
            payload.setdefault("run_id", run_id)
            payload.setdefault("run_kind", "custom_test")
            payload.setdefault("project_id", project_id)
            payload.setdefault("test_id", test_id)
            payload.setdefault("name", spec.name)
            payload.setdefault("module_ids", list(spec.module_ids))
            payload.setdefault("source_identity", source_identity)
            payload.setdefault("architecture_revision_id", arch.id if arch else None)
            payload.setdefault("approval_binding_hash", spec.approval_binding_hash)
            payload.setdefault("executed_at", _utc_now_iso())
            self._persist_workbench_run(payload)
            return payload

        if automatic:
            decision = self.evaluate_automation_action(
                project_id,
                "auto_execute_approved",
                scope_kind=ScopeKind.SELECTED_TESTS,
            )
            if not decision.allowed:
                return _finalize({
                    "verdict": "BLOCKED",
                    "failure_classification": "policy_blocked",
                    "reason": f"AutomationPolicy denied automatic execution: {decision.reason}",
                    "exit_code": None,
                    "duration_ms": 0.0,
                    "cleanup_outcome": "not_started",
                })

        compat = self.validate_custom_test(test_id)
        if not compat.ready_for_approval:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "compatibility_blocked",
                "reason": f"Compatibility validation failed ({[s.value for s in compat.statuses]}): {'; '.join(compat.issues)}",
                "compatibility_statuses": [s.value for s in compat.statuses],
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        approval = self.is_approval_valid(test_id)
        if not approval.get("valid", False):
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "approval_required",
                "reason": f"Approval required or invalidated: {approval.get('reason', 'unapproved')}",
                "approval": approval,
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        if spec.test_type == CustomTestType.EXECUTABLE_SCRIPT and not explicit_authorization:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "untrusted_containment_required",
                "reason": "Untrusted executable_script tests are blocked without OS/container isolation or explicit operator authorization; ULVO process supervision is not an OS security sandbox.",
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        raw_argv: List[str] = []
        if spec.command_argv:
            raw_argv = [str(a) for a in spec.command_argv]
        elif isinstance(spec.inputs, dict) and isinstance(spec.inputs.get("argv"), list) and spec.inputs["argv"]:
            raw_argv = [str(a) for a in spec.inputs["argv"]]
        elif spec.command_or_script and spec.command_or_script.strip():
            raw_argv = [a.strip('"').strip("'") for a in shlex.split(spec.command_or_script, posix=False)]

        if not raw_argv:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "missing_command",
                "reason": "Custom test has no executable command_argv or command_or_script configured.",
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        try:
            validate_command_arguments(raw_argv)
        except ValueError as exc:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "invalid_command_arguments",
                "reason": str(exc),
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        cwd = root
        working_dir = spec.inputs.get("working_dir") if isinstance(spec.inputs, dict) else None
        if working_dir:
            try:
                cwd = validate_execution_scope(root / str(working_dir), str(root))
            except ValueError as exc:
                return _finalize({
                    "verdict": "BLOCKED",
                    "failure_classification": "path_escape_blocked",
                    "reason": f"working_dir escapes project root or violates reparse safety: {exc}",
                    "exit_code": None,
                    "duration_ms": 0.0,
                    "cleanup_outcome": "not_started",
                })

        exe_head = raw_argv[0].lower()
        needs_managed_runtime = exe_head in ("python", "python3", "pytest", "uv", "node", "npm", "cargo") or bool(spec.runtime_requirements)
        ulvo_bin = self._resolve_ulvo_binary()
        exec_argv = list(raw_argv)
        transport = "bounded_readonly_direct"
        runtime_identity = f"direct:{raw_argv[0]}"
        exec_env = os.environ.copy()

        if needs_managed_runtime:
            from ..execution.providers import (
                ExecutionMode,
                NativeExecutionProvider,
                ProviderUnavailableError,
                resolve_execution_mode,
                select_execution_provider,
            )

            req_mode, _ = resolve_execution_mode(project_root=root)
            try:
                sel_provider, _ = select_execution_provider(
                    mode=req_mode,
                    project_root=root,
                    ulvo_bin=str(ulvo_bin) if ulvo_bin else None,
                    require_ulvo_manifest=False,
                )
            except ProviderUnavailableError as exc:
                return _finalize({
                    "verdict": "ERROR",
                    "failure_classification": "infrastructure_ulvo_unavailable",
                    "reason": str(exc),
                    "exit_code": None,
                    "duration_ms": 0.0,
                    "cleanup_outcome": "not_started",
                })

            if isinstance(sel_provider, NativeExecutionProvider) or ulvo_bin is None:
                resolved_argv, ownership = NativeExecutionProvider().resolve_command(raw_argv, root)
                exec_argv = resolved_argv
                transport = "native_bounded_direct"
                runtime_identity = f"native:{ownership}:{Path(resolved_argv[0]).name}"
                exec_env["UTAVO_ACTIVE_PROVIDER"] = "native"
            else:
                try:
                    auth_vault = resolve_authoritative_vault_root()
                    if auth_vault is not None:
                        exec_env["ULVO_VAULT_ROOT"] = str(auth_vault)
                except ValueError as exc:
                    return _finalize({
                        "verdict": "ERROR",
                        "failure_classification": "infrastructure_vault_conflict",
                        "reason": str(exc),
                        "exit_code": None,
                        "duration_ms": 0.0,
                        "cleanup_outcome": "not_started",
                    })
                has_ulvo_manifest = (root / ".ulvo" / "manifest.toml").is_file()
                if has_ulvo_manifest:
                    exec_argv = [str(ulvo_bin), "run", str(root), "--", *raw_argv]
                    transport = "ulvo_cli_run"
                else:
                    exec_argv = [str(ulvo_bin), "exec", "--", *raw_argv]
                    transport = "ulvo_cli_exec"
                runtime_identity = f"ulvo:{ulvo_bin.name}:{raw_argv[0]}"

        bounded_timeout = max(1, min(int(timeout_seconds), int(spec.execution_policy.timeout_seconds or 300), 300))
        eff_policy = ExecutionPolicy(
            timeout_seconds=float(bounded_timeout),
            max_stdout_bytes=min(int(spec.execution_policy.max_stdout_bytes or 262144), 524288),
            max_stderr_bytes=min(int(spec.execution_policy.max_stderr_bytes or 262144), 524288),
            allow_network_loopback_only=spec.execution_policy.allow_network_loopback_only,
            allowed_working_dir=str(root),
            enforce_process_tree_cleanup=True,
        )
        safety_eval = evaluate_execution_authority(
            target_class=TargetClass.SOURCE_REPO,
            target_identifier=str(cwd),
            requested_action="execute" if explicit_authorization or needs_managed_runtime else "read_only",
            requested_args=exec_argv[1:],
            explicit_authorization=True,
        )
        if safety_eval.decision not in {SafetyDecision.ALLOW, SafetyDecision.ALLOW_READ_ONLY}:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "safety_authority_blocked",
                "reason": f"SafetyAuthority blocked execution ({safety_eval.decision.value}): {safety_eval.reason}",
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        try:
            proc_res = run_bounded_command(
                exec_argv,
                cwd=cwd,
                policy=eff_policy,
                env=exec_env,
                safety_evaluation=safety_eval,
            )
        except PermissionError as exc:
            return _finalize({
                "verdict": "BLOCKED",
                "failure_classification": "safety_authority_blocked",
                "reason": str(exc),
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })
        except FileNotFoundError as exc:
            return _finalize({
                "verdict": "ERROR",
                "failure_classification": "infrastructure_missing_executable",
                "reason": f"Executable not found: {exc}",
                "command_argv": exec_argv,
                "runtime_identity": runtime_identity,
                "exit_code": None,
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
            })

        dur_ms = round(float(proc_res.duration_ms), 2)
        cleanup_outcome = proc_res.process_tree_cleanup_mechanism if proc_res.timed_out else "clean_exit"
        if proc_res.timed_out:
            return _finalize({
                "command_argv": exec_argv,
                "cwd": str(cwd),
                "transport": transport,
                "runtime_identity": runtime_identity,
                "verdict": "TIMEOUT",
                "failure_classification": "execution_timeout",
                "reason": f"Command timed out after {bounded_timeout}s (terminated cleanly via process-tree cleanup; not automatically classified as a target logic defect).",
                "exit_code": None,
                "duration_ms": dur_ms,
                "stdout": proc_res.stdout[-4000:],
                "stderr": proc_res.stderr[-2000:],
                "truncated_stdout": proc_res.stdout_truncated,
                "truncated_stderr": proc_res.stderr_truncated,
                "cleanup_outcome": cleanup_outcome,
            })

        eval_report = self._evaluate_custom_test_observations(
            spec,
            stdout=proc_res.stdout,
            stderr=proc_res.stderr,
            exit_code=proc_res.exit_code,
            root=root,
        )
        verdict = "VERIFIED_PASS" if eval_report["requirements_satisfied"] else "VERIFIED_FAIL"
        failure_cls = "none" if verdict == "VERIFIED_PASS" else "target_assertion_failed"
        return _finalize({
            "command_argv": exec_argv,
            "cwd": str(cwd),
            "transport": transport,
            "runtime_identity": runtime_identity,
            "verdict": verdict,
            "failure_classification": failure_cls,
            "exit_code": proc_res.exit_code,
            "duration_ms": dur_ms,
            "stdout": proc_res.stdout[-4000:],
            "stderr": proc_res.stderr[-2000:],
            "truncated_stdout": proc_res.stdout_truncated,
            "truncated_stderr": proc_res.stderr_truncated,
            "evaluation": eval_report,
            "cleanup_outcome": cleanup_outcome,
            "receipt": {
                "transport": transport,
                "runtime_identity": runtime_identity,
                "safety_decision": safety_eval.decision.value,
                "cwd": str(cwd),
                "exit_code": proc_res.exit_code,
                "duration_ms": dur_ms,
            },
        })

    def execute_scoped_plan(
        self,
        project_id: str,
        scope_kind: ScopeKind | str,
        *,
        module_ids: Sequence[str] = (),
        test_ids: Sequence[str] = (),
        timeout_seconds: int = 60,
        approved_plan_hash: Optional[str] = None,
        automatic: bool = False,
        explicit_authorization: bool = False,
    ) -> Dict[str, Any]:
        """Resolve and execute a scoped plan with honest coverage accounting and durable SQLite persistence."""
        run_id = f"wbplan-{uuid4().hex[:12]}"
        canonical_scope = normalize_scope_kind(scope_kind)
        root = self._get_project_root(project_id).resolve()
        source_identity = self._compute_source_identity(root)
        arch = self.get_latest_architecture(project_id)
        plan = self.resolve_scoped_plan(
            project_id,
            canonical_scope,
            module_ids=module_ids,
            test_ids=test_ids,
        )

        if approved_plan_hash and plan.plan_hash != approved_plan_hash:
            blocked_rec = {
                "run_id": run_id,
                "run_kind": "scoped_plan",
                "project_id": project_id,
                "source_identity": source_identity,
                "architecture_revision_id": plan.architecture_revision_id,
                "scope_kind": canonical_scope.value,
                "plan_hash": plan.plan_hash,
                "approved_plan_hash": approved_plan_hash,
                "verdict": "BLOCKED",
                "overall_verdict": "BLOCKED",
                "whole_product_qualified": False,
                "reason": f"Resolved plan hash '{plan.plan_hash}' does not match approved_plan_hash '{approved_plan_hash}'.",
                "selected_module_ids": list(plan.selected_module_ids),
                "untested_module_ids": list(plan.selected_module_ids),
                "duration_ms": 0.0,
                "cleanup_outcome": "not_started",
                "executed_at": _utc_now_iso(),
            }
            self._persist_workbench_run(blocked_rec)
            return blocked_rec

        if automatic:
            decision = self.evaluate_automation_action(
                project_id,
                "auto_execute_approved",
                scope_kind=canonical_scope,
            )
            if not decision.allowed:
                blocked_rec = {
                    "run_id": run_id,
                    "run_kind": "scoped_plan",
                    "project_id": project_id,
                    "source_identity": source_identity,
                    "architecture_revision_id": plan.architecture_revision_id,
                    "scope_kind": canonical_scope.value,
                    "plan_hash": plan.plan_hash,
                    "verdict": "BLOCKED",
                    "overall_verdict": "BLOCKED",
                    "whole_product_qualified": False,
                    "reason": f"AutomationPolicy denied automatic scoped execution: {decision.reason}",
                    "selected_module_ids": list(plan.selected_module_ids),
                    "untested_module_ids": list(plan.selected_module_ids),
                    "duration_ms": 0.0,
                    "cleanup_outcome": "not_started",
                    "executed_at": _utc_now_iso(),
                }
                self._persist_workbench_run(blocked_rec)
                return blocked_rec

        t0 = time.perf_counter()
        results: List[Dict[str, Any]] = []
        passed = failed = blocked = errors = timeouts = 0
        exercised_mods: set[str] = set()
        passed_mods: set[str] = set()
        failed_mods: set[str] = set()
        blocked_mods: set[str] = set()

        for tid in plan.selected_test_ids:
            res = self.execute_custom_test(
                project_id,
                tid,
                timeout_seconds=timeout_seconds,
                automatic=automatic,
                explicit_authorization=explicit_authorization,
            )
            results.append(res)
            mids = list(res.get("module_ids") or [])
            v = res["verdict"]
            if v == "VERIFIED_PASS":
                passed += 1
                exercised_mods.update(mids)
                passed_mods.update(mids)
            elif v == "VERIFIED_FAIL":
                failed += 1
                exercised_mods.update(mids)
                failed_mods.update(mids)
            elif v == "TIMEOUT":
                timeouts += 1
                exercised_mods.update(mids)
                blocked_mods.update(mids)
            elif v == "ERROR":
                errors += 1
                blocked_mods.update(mids)
            else:
                blocked += 1
                blocked_mods.update(mids)

        dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        all_arch_mods = {m.id: m for m in (arch.modules if arch else [])}
        selected_set = set(plan.selected_module_ids)
        mods_with_reqs = [mid for mid in plan.selected_module_ids if mid in all_arch_mods and all_arch_mods[mid].requirement_ids]
        mods_with_tests = [
            mid for mid in plan.selected_module_ids
            if any(mid in (r.get("module_ids") or []) for r in results)
        ]
        untested_in_scope = [mid for mid in plan.selected_module_ids if mid not in exercised_mods]
        untested_out_of_scope = [mid for mid in all_arch_mods if mid not in selected_set]
        all_untested = list(dict.fromkeys(untested_in_scope + untested_out_of_scope))

        if not results:
            test_run_verdict = "NOT_VERIFIED"
        elif failed > 0:
            test_run_verdict = "VERIFIED_FAIL"
        elif timeouts > 0:
            test_run_verdict = "TIMEOUT"
        elif errors > 0:
            test_run_verdict = "ERROR"
        elif blocked > 0:
            test_run_verdict = "BLOCKED"
        else:
            test_run_verdict = "VERIFIED_PASS"

        whole_product_qualified = (
            canonical_scope == ScopeKind.WHOLE_PRODUCT
            and test_run_verdict == "VERIFIED_PASS"
            and len(plan.selected_module_ids) > 0
            and len(untested_in_scope) == 0
            and len(untested_out_of_scope) == 0
        )

        if canonical_scope == ScopeKind.WHOLE_PRODUCT and test_run_verdict == "VERIFIED_PASS" and not whole_product_qualified:
            overall = "NOT_VERIFIED"
        else:
            overall = test_run_verdict

        rec = {
            "run_id": run_id,
            "run_kind": "scoped_plan",
            "project_id": project_id,
            "source_identity": source_identity,
            "architecture_revision_id": plan.architecture_revision_id,
            "scope_kind": canonical_scope.value,
            "plan_hash": plan.plan_hash,
            "selected_module_ids": list(plan.selected_module_ids),
            "modules_with_requirements": mods_with_reqs,
            "modules_with_mapped_tests": mods_with_tests,
            "exercised_module_ids": sorted(exercised_mods),
            "passed_module_ids": sorted(passed_mods - failed_mods),
            "failed_module_ids": sorted(failed_mods),
            "blocked_module_ids": sorted(blocked_mods),
            "untested_in_scope_module_ids": untested_in_scope,
            "untested_module_ids": all_untested,
            "module_pass_implies_whole_product_pass": whole_product_qualified,
            "whole_product_qualified": whole_product_qualified,
            "test_run_verdict": test_run_verdict,
            "verdict": overall,
            "overall_verdict": overall,
            "duration_ms": dur_ms,
            "cleanup_outcome": "all_tests_completed",
            "summary": {
                "total": len(results),
                "passed": passed,
                "failed": failed,
                "blocked": blocked,
                "errors": errors,
                "timeouts": timeouts,
            },
            "test_results": results,
            "executed_at": _utc_now_iso(),
        }
        self._persist_workbench_run(rec)
        return rec
