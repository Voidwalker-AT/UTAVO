"""Authoritative WorkbenchService for architecture mapping, custom tests, validation, scoping, automation policy, and backlog."""

from __future__ import annotations

import json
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
from .models import (
    ApprovalState,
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
                    sub_pkgs = [c for c in sorted(pkg.iterdir()) if c.is_dir() and (c / "__init__.py").is_file()]
                    if sub_pkgs:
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

    def _compute_approval_binding(self, spec: CustomTestSpec, project_id: str) -> str:
        root = self._get_project_root(project_id)
        arch = self.get_latest_architecture(project_id)
        policy = self.get_automation_policy(project_id)
        return stable_hash({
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
        scope_kind: ScopeKind,
        *,
        module_ids: Sequence[str] = (),
        requirement_ids: Sequence[str] = (),
        test_ids: Sequence[str] = (),
    ) -> ScopedPlanProposal:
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
        prop.plan_hash = stable_hash(prop.model_dump(mode="json", exclude={"plan_hash", "created_at"}))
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

    def execute_custom_test(
        self,
        project_id: str,
        test_id: str,
        *,
        timeout_seconds: int = 60,
    ) -> Dict[str, Any]:
        """Execute a validated, approved custom test safely with shell=False and bounded timeout."""
        root = self._get_project_root(project_id).resolve()
        spec = self.get_custom_test(test_id)
        if spec is None or spec.project_id != project_id:
            raise ValueError(f"Custom test '{test_id}' not found for project '{project_id}'.")

        compat = self.validate_custom_test(test_id)
        if not compat.ready_for_approval:
            return {
                "test_id": test_id,
                "name": spec.name,
                "verdict": "BLOCKED",
                "reason": f"Compatibility validation failed ({[s.value for s in compat.statuses]}): {'; '.join(compat.issues)}",
                "compatibility_statuses": [s.value for s in compat.statuses],
                "exit_code": None,
                "duration_ms": 0.0,
            }

        approval = self.is_approval_valid(test_id)
        if not approval.get("valid", False):
            return {
                "test_id": test_id,
                "name": spec.name,
                "verdict": "BLOCKED",
                "reason": f"Approval required or invalidated: {approval.get('reason', 'unapproved')}",
                "approval": approval,
                "exit_code": None,
                "duration_ms": 0.0,
            }

        if not spec.command_or_script or not spec.command_or_script.strip():
            return {
                "test_id": test_id,
                "name": spec.name,
                "verdict": "BLOCKED",
                "reason": "Custom test has no executable command_or_script configured.",
                "exit_code": None,
                "duration_ms": 0.0,
            }

        cwd = root
        working_dir = spec.inputs.get("working_dir") if isinstance(spec.inputs, dict) else None
        if working_dir:
            cand = (root / str(working_dir)).resolve()
            if not str(cand).startswith(str(root)):
                return {
                    "test_id": test_id,
                    "name": spec.name,
                    "verdict": "BLOCKED",
                    "reason": f"working_dir escapes project root: {working_dir}",
                    "exit_code": None,
                    "duration_ms": 0.0,
                }
            cwd = cand

        argv = shlex.split(spec.command_or_script, posix=False)
        argv = [a.strip('"').strip("'") for a in argv]
        if argv and argv[0].lower() in ("python", "python3"):
            argv[0] = sys.executable
        elif argv and argv[0].lower() == "pytest":
            argv = [sys.executable, "-m", "pytest", *argv[1:]]

        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=max(1, min(int(timeout_seconds), 300)),
                shell=False,
            )
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            verdict = "VERIFIED_PASS" if proc.returncode == 0 else "VERIFIED_FAIL"
            return {
                "test_id": test_id,
                "name": spec.name,
                "module_ids": list(spec.module_ids),
                "command_argv": argv,
                "cwd": str(cwd),
                "verdict": verdict,
                "exit_code": proc.returncode,
                "duration_ms": dur_ms,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-2000:],
                "executed_at": _utc_now_iso(),
            }
        except subprocess.TimeoutExpired as exc:
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "test_id": test_id,
                "name": spec.name,
                "module_ids": list(spec.module_ids),
                "command_argv": argv,
                "cwd": str(cwd),
                "verdict": "VERIFIED_FAIL",
                "reason": f"Command timed out after {timeout_seconds}s",
                "exit_code": None,
                "duration_ms": dur_ms,
                "stdout": (exc.stdout or "")[-2000:] if isinstance(exc.stdout, str) else "",
                "stderr": (exc.stderr or "")[-1000:] if isinstance(exc.stderr, str) else "",
                "executed_at": _utc_now_iso(),
            }

    def execute_scoped_plan(
        self,
        project_id: str,
        scope_kind: ScopeKind,
        *,
        module_ids: Sequence[str] = (),
        test_ids: Sequence[str] = (),
        timeout_seconds: int = 60,
    ) -> Dict[str, Any]:
        """Resolve and execute a scoped modular or whole-product plan with honest untested-module accounting."""
        plan = self.resolve_scoped_plan(
            project_id,
            scope_kind,
            module_ids=module_ids,
            test_ids=test_ids,
        )
        results: List[Dict[str, Any]] = []
        passed = failed = blocked = 0
        for tid in plan.selected_test_ids:
            res = self.execute_custom_test(project_id, tid, timeout_seconds=timeout_seconds)
            results.append(res)
            if res["verdict"] == "VERIFIED_PASS":
                passed += 1
            elif res["verdict"] == "VERIFIED_FAIL":
                failed += 1
            else:
                blocked += 1

        if not results:
            overall = "NOT_VERIFIED"
        elif failed > 0:
            overall = "VERIFIED_FAIL"
        elif blocked > 0:
            overall = "BLOCKED"
        else:
            overall = "VERIFIED_PASS"

        return {
            "project_id": project_id,
            "scope_kind": plan.scope_kind.value,
            "plan_hash": plan.plan_hash,
            "selected_module_ids": list(plan.selected_module_ids),
            "untested_module_ids": list(plan.untested_module_ids),
            "module_pass_implies_whole_product_pass": plan.module_pass_implies_whole_product_pass,
            "overall_verdict": overall,
            "summary": {"total": len(results), "passed": passed, "failed": failed, "blocked": blocked},
            "test_results": results,
            "executed_at": _utc_now_iso(),
        }
