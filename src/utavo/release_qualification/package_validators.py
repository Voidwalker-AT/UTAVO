"""UTAVO v1.5.0 Phases R7-R10 — WinGet, Scoop, Python Dist, and Chocolatey Validators."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def validate_winget_manifest_bundle(
    *,
    version_manifest: Dict[str, Any],
    default_locale_manifest: Dict[str, Any],
    installer_manifest: Dict[str, Any],
    expected_installer_sha256: Optional[str] = None,
    observed_arp_entry: Optional[Dict[str, Any]] = None,
    external_validation_status: str = "NOT_EXECUTED",
) -> Dict[str, Any]:
    """Validate WinGet multi-file manifests & compare against observed ARP registration."""
    issues: List[Dict[str, str]] = []
    pkg_id = version_manifest.get("PackageIdentifier")
    pkg_ver = version_manifest.get("PackageVersion")

    for label, m in (("defaultLocale", default_locale_manifest), ("installer", installer_manifest)):
        if m.get("PackageIdentifier") != pkg_id:
            issues.append({"code": "package_identifier_mismatch", "message": f"{label} PackageIdentifier != {pkg_id}"})
        if m.get("PackageVersion") != pkg_ver:
            issues.append({"code": "package_version_mismatch", "message": f"{label} PackageVersion != {pkg_ver}"})

    for field in ("Publisher", "PackageName", "License", "ShortDescription"):
        if not default_locale_manifest.get(field):
            issues.append({"code": "missing_locale_field", "message": f"Missing defaultLocale.{field}"})
    lic_url = str(default_locale_manifest.get("LicenseUrl") or "")
    if lic_url and not (lic_url.startswith("https://") or lic_url.startswith("http://")):
        issues.append({"code": "invalid_license_url", "message": f"Invalid LicenseUrl: {lic_url!r}"})
    if lic_url and ("example.com" in lic_url or "invalid" in lic_url.lower() or "404" in lic_url):
        issues.append({"code": "suspicious_license_url", "message": f"Invalid/placeholder LicenseUrl: {lic_url!r}"})

    installers = installer_manifest.get("Installers") or []
    if not isinstance(installers, list) or not installers:
        issues.append({"code": "missing_installers", "message": "Installer manifest has no Installers entries"})
    else:
        inst = installers[0]
        arch = inst.get("Architecture")
        if arch not in ("x64", "x86", "arm64", "neutral"):
            issues.append({"code": "invalid_architecture", "message": f"Unsupported Architecture: {arch!r}"})
        sha = str(inst.get("InstallerSha256") or "").strip()
        if not SHA256_RE.match(sha):
            issues.append({"code": "invalid_installer_sha256", "message": f"Invalid InstallerSha256: {sha!r}"})
        elif expected_installer_sha256 and sha.lower() != expected_installer_sha256.strip().lower():
            issues.append({"code": "installer_sha256_mismatch", "message": f"Manifest SHA-256 {sha} != expected {expected_installer_sha256}"})
        switches = inst.get("InstallerSwitches") or installer_manifest.get("InstallerSwitches") or {}
        if not switches.get("Silent"):
            issues.append({"code": "missing_silent_switch", "message": "Missing InstallerSwitches.Silent"})

        arp_entries = inst.get("AppsAndFeaturesEntries") or installer_manifest.get("AppsAndFeaturesEntries") or []
        if observed_arp_entry is not None:
            if not arp_entries:
                issues.append({"code": "missing_apps_and_features_entries", "message": "Manifest lacks AppsAndFeaturesEntries while installer creates ARP entry"})
            else:
                e0 = arp_entries[0]
                for k in ("DisplayName", "DisplayVersion", "Publisher"):
                    if k in observed_arp_entry and e0.get(k) and str(e0.get(k)) != str(observed_arp_entry.get(k)):
                        issues.append({"code": f"arp_{k.lower()}_mismatch", "message": f"Manifest {k}={e0.get(k)!r} != observed ARP {observed_arp_entry.get(k)!r}"})

    local_schema_ok = len(issues) == 0
    return {
        "valid": local_schema_ok,
        "package_identifier": pkg_id,
        "package_version": pkg_ver,
        "issues": issues,
        "verdicts": {
            "LOCAL_SCHEMA_VALIDATION": "VERIFIED_PASS" if local_schema_ok else "VERIFIED_FAIL",
            "LOCAL_INSTALLER_QUALIFICATION": "VERIFIED_PASS" if (local_schema_ok and observed_arp_entry is not None) else ("NOT_EXECUTED" if observed_arp_entry is None else "VERIFIED_FAIL"),
            "MICROSOFT_EXTERNAL_VALIDATION": external_validation_status,
            "MICROSOFT_MODERATOR_APPROVAL": "NOT_EXECUTED",
            "PUBLIC_INDEX_AVAILABILITY": "NOT_EXECUTED",
        },
    }


def validate_scoop_manifest(
    manifest: Dict[str, Any],
    *,
    arch: str = "64bit",
    expected_version: Optional[str] = None,
    expected_effective_sha256: Optional[str] = None,
    observed_cli_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate Scoop manifest using EFFECTIVE architecture-specific URL/hash (catches stale arch blocks)."""
    issues: List[Dict[str, str]] = []
    ver = str(manifest.get("version") or "").strip()
    if not ver:
        issues.append({"code": "missing_version", "message": "Scoop manifest missing version"})
    elif expected_version and ver != expected_version:
        issues.append({"code": "version_mismatch", "message": f"Manifest version {ver} != expected {expected_version}"})

    top_url = manifest.get("url")
    top_hash = manifest.get("hash")
    arch_block = (manifest.get("architecture") or {}).get(arch) if isinstance(manifest.get("architecture"), dict) else None

    eff_url = (arch_block.get("url") if isinstance(arch_block, dict) and arch_block.get("url") else top_url)
    eff_hash = (arch_block.get("hash") if isinstance(arch_block, dict) and arch_block.get("hash") else top_hash)

    if isinstance(eff_url, list):
        eff_url = eff_url[0] if eff_url else None
    if isinstance(eff_hash, list):
        eff_hash = eff_hash[0] if eff_hash else None

    if not eff_url:
        issues.append({"code": "missing_effective_url", "message": f"No effective URL for arch={arch}"})
    if not eff_hash:
        issues.append({"code": "missing_effective_hash", "message": f"No effective hash for arch={arch}"})

    if ver and isinstance(eff_url, str) and ver not in eff_url and isinstance(top_url, str) and ver in top_url:
        issues.append({
            "code": "stale_architecture_artifact",
            "message": f"Effective architecture.{arch}.url ({eff_url}) does not contain manifest version {ver} while top-level url does",
        })
    if ver and isinstance(eff_url, str) and re.search(r"v\d+\.\d+\.\d+", eff_url) and f"v{ver}" not in eff_url and ver not in eff_url:
        issues.append({
            "code": "effective_url_version_mismatch",
            "message": f"Effective URL ({eff_url}) references a different version than manifest version {ver}",
        })

    if expected_effective_sha256 and isinstance(eff_hash, str):
        clean_h = eff_hash.replace("sha256:", "").strip().lower()
        if clean_h != expected_effective_sha256.strip().lower():
            issues.append({
                "code": "effective_hash_mismatch",
                "message": f"Effective arch hash {clean_h} != expected {expected_effective_sha256}",
            })

    if observed_cli_version is not None and ver and ver not in observed_cli_version:
        issues.append({
            "code": "backend_version_desync",
            "message": f"Observed CLI backend version ({observed_cli_version!r}) does not match Scoop manifest version {ver!r}",
        })

    return {
        "valid": len(issues) == 0,
        "version": ver,
        "effective_arch": arch,
        "effective_url": eff_url,
        "effective_hash": eff_hash,
        "issues": issues,
    }


def validate_python_distribution(
    *,
    pyproject_path: Path,
    wheel_path: Optional[Path] = None,
    sdist_path: Optional[Path] = None,
    installed_import_path: Optional[str] = None,
    source_checkout_root: Optional[Path] = None,
    test_passed_count: Optional[int] = None,
    test_skipped_count: Optional[int] = None,
) -> Dict[str, Any]:
    issues: List[Dict[str, str]] = []
    meta = {}
    if not Path(pyproject_path).is_file():
        issues.append({"code": "missing_pyproject", "message": f"pyproject.toml not found: {pyproject_path}"})
    else:
        data = tomllib.loads(Path(pyproject_path).read_text(encoding="utf-8"))
        proj = data.get("project") or {}
        meta = {
            "name": proj.get("name"),
            "version": proj.get("version"),
            "requires_python": proj.get("requires-python"),
            "scripts": list((proj.get("scripts") or {}).keys()),
            "optional_deps": list((proj.get("optional-dependencies") or {}).keys()),
        }
        if not proj.get("name") or not proj.get("version"):
            issues.append({"code": "missing_project_metadata", "message": "pyproject.toml missing project.name or project.version"})

    if wheel_path is not None and not Path(wheel_path).is_file():
        issues.append({"code": "missing_wheel", "message": f"Wheel not found: {wheel_path}"})
    if sdist_path is not None and not Path(sdist_path).is_file():
        issues.append({"code": "missing_sdist", "message": f"Sdist not found: {sdist_path}"})

    if installed_import_path and source_checkout_root:
        try:
            imp_r = Path(installed_import_path).resolve()
            src_r = Path(source_checkout_root).resolve()
            if imp_r == src_r or src_r in imp_r.parents:
                issues.append({"code": "source_checkout_import_leak", "message": f"Imported from source checkout {imp_r} instead of installed wheel"})
        except Exception:
            pass

    if test_passed_count is not None and test_passed_count == 0 and (test_skipped_count or 0) > 0:
        issues.append({"code": "skipped_only_test_suite", "message": f"Test suite had 0 passed and {test_skipped_count} skipped tests"})

    return {"valid": len(issues) == 0, "metadata": meta, "issues": issues}


def validate_chocolatey_package(
    *,
    nuspec_xml: str,
    install_ps1: str,
    expected_version: Optional[str] = None,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    issues: List[Dict[str, str]] = []
    ver_m = re.search(r"<version>([^<]+)</version>", nuspec_xml)
    id_m = re.search(r"<id>([^<]+)</id>", nuspec_xml)
    if not id_m:
        issues.append({"code": "missing_nuspec_id", "message": "Missing <id> in .nuspec"})
    if not ver_m:
        issues.append({"code": "missing_nuspec_version", "message": "Missing <version> in .nuspec"})
    elif expected_version and ver_m.group(1).strip() != expected_version:
        issues.append({"code": "nuspec_version_mismatch", "message": f"nuspec version {ver_m.group(1)} != {expected_version}"})
    if "Install-ChocolateyPackage" not in install_ps1 and "Install-ChocolateyZipPackage" not in install_ps1:
        issues.append({"code": "missing_install_helper", "message": "install script missing Install-Chocolatey*Package"})
    if expected_sha256 and expected_sha256.lower() not in install_ps1.lower():
        issues.append({"code": "install_script_checksum_mismatch", "message": "Expected SHA-256 not present in install script"})
    return {
        "valid": len(issues) == 0,
        "package_id": id_m.group(1).strip() if id_m else None,
        "version": ver_m.group(1).strip() if ver_m else None,
        "issues": issues,
    }
