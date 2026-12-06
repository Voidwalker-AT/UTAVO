"""Versioned declarative JSON catalog loader using importlib.resources."""

import hashlib
import json
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional, Set

from ..models.qualification import QualificationProfile, VerificationRequirement


class CatalogError(Exception):
    """Raised when catalog resources are invalid or inconsistent."""


class CentralCatalog:
    """In-memory view of the versioned central qualification catalog."""

    def __init__(
        self,
        version: str,
        content_hash: str,
        requirements: Dict[str, VerificationRequirement],
        profiles: Dict[str, QualificationProfile],
    ):
        self.version = version
        self.content_hash = content_hash
        self.requirements = requirements
        self.profiles = profiles

    @property
    def known_domains(self) -> Set[str]:
        out: Set[str] = set()
        for r in self.requirements.values():
            out.update(r.domains)
        for p in self.profiles.values():
            out.add(p.domain)
        return out

    @property
    def known_categories(self) -> Set[str]:
        out: Set[str] = set()
        for r in self.requirements.values():
            out.update(r.categories)
        for p in self.profiles.values():
            out.add(p.category)
        return out

    @property
    def known_capabilities(self) -> Set[str]:
        out: Set[str] = set()
        for r in self.requirements.values():
            out.update(r.capabilities)
        for p in self.profiles.values():
            out.update(p.capability_requirement_ids.keys())
        return out

    def list_requirements(
        self,
        level: Optional[str] = None,
        domain: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[VerificationRequirement]:
        items = list(self.requirements.values())
        if level:
            items = [r for r in items if r.level.value == level]
        if domain:
            items = [r for r in items if domain in r.domains]
        if category:
            items = [r for r in items if category in r.categories]
        return sorted(items, key=lambda r: (r.level.value, r.id))

    def list_profiles(self) -> List[QualificationProfile]:
        return sorted(self.profiles.values(), key=lambda p: p.id)

    def get_requirement(self, requirement_id: str) -> VerificationRequirement:
        if requirement_id not in self.requirements:
            raise CatalogError(f"Unknown requirement: '{requirement_id}'")
        return self.requirements[requirement_id]

    def get_profile(self, profile_id: str) -> QualificationProfile:
        if profile_id not in self.profiles:
            raise CatalogError(f"Unknown qualification profile: '{profile_id}'")
        return self.profiles[profile_id]


def load_catalog_from_dicts(raw_docs: List[dict]) -> CentralCatalog:
    """Validate and construct a CentralCatalog from parsed JSON documents."""
    requirements: Dict[str, VerificationRequirement] = {}
    profiles: Dict[str, QualificationProfile] = {}
    versions: List[str] = []

    for doc in raw_docs:
        ver = str(doc.get("catalog_version", "1.0.0"))
        versions.append(ver)
        for req_data in doc.get("requirements", []):
            req = VerificationRequirement.model_validate(req_data)
            if req.id in requirements:
                raise CatalogError(f"Duplicate requirement ID in catalog: '{req.id}'")
            requirements[req.id] = req
        for prof_data in doc.get("profiles", []):
            prof = QualificationProfile.model_validate(prof_data)
            if prof.id in profiles:
                raise CatalogError(f"Duplicate profile ID in catalog: '{prof.id}'")
            profiles[prof.id] = prof

    for prof in profiles.values():
        for req_id in (
            prof.mandatory_requirement_ids
            + prof.prerequisite_requirement_ids
            + prof.optional_requirement_ids
        ):
            if req_id not in requirements:
                raise CatalogError(f"Profile '{prof.id}' references unknown requirement '{req_id}'")
        for cap, req_ids in prof.capability_requirement_ids.items():
            for req_id in req_ids:
                if req_id not in requirements:
                    raise CatalogError(
                        f"Profile '{prof.id}' capability '{cap}' references unknown requirement '{req_id}'"
                    )

    canonical = json.dumps(raw_docs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    content_hash = hashlib.sha256(canonical).hexdigest()
    catalog_version = versions[0] if len(set(versions)) == 1 and versions else "+".join(sorted(set(versions)))
    return CentralCatalog(
        version=catalog_version,
        content_hash=content_hash,
        requirements=requirements,
        profiles=profiles,
    )


def load_default_catalog(extra_paths: Optional[List[Path]] = None) -> CentralCatalog:
    """Load packaged declarative JSON catalog files from utavo.catalog.data."""
    data_pkg = resources.files("utavo.catalog.data")
    json_names = sorted(
        entry.name for entry in data_pkg.iterdir() if entry.name.endswith(".json")
    )
    if not json_names:
        raise CatalogError("No packaged catalog JSON files found in utavo.catalog.data")

    raw_docs: List[dict] = []
    for name in json_names:
        text = data_pkg.joinpath(name).read_text(encoding="utf-8")
        raw_docs.append(json.loads(text))

    if extra_paths:
        for path in sorted(extra_paths):
            raw_docs.append(json.loads(path.read_text(encoding="utf-8")))

    return load_catalog_from_dicts(raw_docs)
