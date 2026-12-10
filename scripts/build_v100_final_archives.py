"""Phase 19: Build & independently verify the 3 immutable SHA256SUMS.txt-backed acceptance archives."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import zipfile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def build_and_verify_archive(zip_path: pathlib.Path, files: list[tuple[pathlib.Path, str]]) -> dict:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    hashes: list[tuple[str, str, int]] = []
    seen: set[str] = set()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for src_path, arcname in files:
            arc_posix = arcname.replace("\\", "/")
            if not src_path.is_file():
                raise FileNotFoundError(f"Required evidence file missing: {src_path}")
            if arc_posix in seen:
                raise ValueError(f"Duplicate arcname: {arc_posix}")
            seen.add(arc_posix)
            data = src_path.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            zf.writestr(arc_posix, data)
            hashes.append((sha, arc_posix, len(data)))
        manifest = "\n".join(f"{sha}  {arc}" for sha, arc, _ in hashes) + "\n"
        zf.writestr("SHA256SUMS.txt", manifest.encode("utf-8"))

    # Independent verification
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"CRC check failed on {bad}"
        names = zf.namelist()
        assert len(names) == len(set(names)), "Duplicate member names in archive"
        lines = [l for l in zf.read("SHA256SUMS.txt").decode("utf-8").splitlines() if l.strip()]
        expected = {l.split("  ", 1)[1]: l.split("  ", 1)[0] for l in lines}
        members = [n for n in names if n != "SHA256SUMS.txt"]
        assert set(members) == set(expected.keys()), "Uncovered or missing members vs SHA256SUMS.txt"
        for m, exp_h in expected.items():
            act_h = hashlib.sha256(zf.read(m)).hexdigest()
            assert act_h == exp_h, f"SHA-256 mismatch for {m}"

    outer_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    return {
        "archive_path": str(zip_path),
        "outer_sha256": outer_sha,
        "archive_bytes": zip_path.stat().st_size,
        "member_count_excluding_manifest": len(hashes),
        "crc_ok": True,
        "no_duplicates": True,
        "all_members_sha256_verified": True,
    }


def main() -> None:
    sw_dir = pathlib.Path(r"E:\Workspace\Audits\UTAVO\SecurityWorkbenchMigration")
    utavo_audit = pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable")
    ulvo_audit = pathlib.Path(r"E:\Workspace\Audits\ULVO\CompleteProduct")
    utavo_repo = pathlib.Path(r"E:\Workspace\Active\UTAVO")

    a1 = build_and_verify_archive(
        sw_dir / "SECURITYWORKBENCH_MIGRATION_ACCEPTANCE_EVIDENCE.zip",
        [
            (sw_dir / "SECURITYWORKBENCH_FILE_INVENTORY.jsonl.gz", "audit/SECURITYWORKBENCH_FILE_INVENTORY.jsonl.gz"),
            (sw_dir / "SECURITYWORKBENCH_ARCHITECTURE_AUDIT.md", "audit/SECURITYWORKBENCH_ARCHITECTURE_AUDIT.md"),
            (sw_dir / "SECURITYWORKBENCH_CAPABILITY_MATRIX.json", "audit/SECURITYWORKBENCH_CAPABILITY_MATRIX.json"),
            (sw_dir / "SECURITYWORKBENCH_DEPENDENCY_AUDIT.json", "audit/SECURITYWORKBENCH_DEPENDENCY_AUDIT.json"),
            (sw_dir / "SECURITYWORKBENCH_MIGRATION_PLAN.md", "audit/SECURITYWORKBENCH_MIGRATION_PLAN.md"),
            (sw_dir / "RECOVERY_VERIFICATION.json", "retirement/RECOVERY_VERIFICATION.json"),
            (sw_dir / "RETIREMENT_AND_POST_RETIREMENT_PROOF.json", "retirement/RETIREMENT_AND_POST_RETIREMENT_PROOF.json"),
            (utavo_repo / "src/utavo/security/__init__.py", "migrated_code/security/__init__.py"),
            (utavo_repo / "src/utavo/security/profiles.py", "migrated_code/security/profiles.py"),
            (utavo_repo / "src/utavo/security/assessment.py", "migrated_code/security/assessment.py"),
            (utavo_repo / "src/utavo/security/resilience_lab.py", "migrated_code/security/resilience_lab.py"),
            (utavo_repo / "src/utavo/security/parsers.py", "migrated_code/security/parsers.py"),
            (utavo_repo / "src/utavo/cli/commands/security.py", "migrated_code/cli/security.py"),
            (utavo_repo / "tests/unit/test_security_integration_and_boundaries.py", "tests/test_security_integration_and_boundaries.py"),
        ],
    )

    a2 = build_and_verify_archive(
        utavo_audit / "UTAVO_V100_FINAL_SECURITY_AND_OPERATIONAL_ACCEPTANCE_EVIDENCE.zip",
        [
            (utavo_audit / "PHASE_6_7_UTAVO_DESKTOP_RECONCILED_BUILD.json", "desktop/PHASE_6_7_UTAVO_DESKTOP_RECONCILED_BUILD.json"),
            (utavo_audit / "PHASE_8_UTAVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json", "desktop/PHASE_8_UTAVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json"),
            (utavo_audit / "PHASE_8_UTAVO_DESKTOP_LIVE.png", "desktop/PHASE_8_UTAVO_DESKTOP_LIVE.png"),
            (utavo_audit / "PHASE_10_UTAVO_ZERO_SKIP_SUMMARY.json", "regression/PHASE_10_UTAVO_ZERO_SKIP_SUMMARY.json"),
            (utavo_audit / "PHASE_10_UTAVO_ZERO_SKIP_JUNIT.xml", "regression/PHASE_10_UTAVO_ZERO_SKIP_JUNIT.xml"),
            (utavo_audit / "PHASE_10_UTAVO_ZERO_SKIP_RAW.log", "regression/PHASE_10_UTAVO_ZERO_SKIP_RAW.log"),
            (utavo_audit / "PHASE_13_REAL_SOFTWARE_AND_SERVICE_QUALIFICATION.json", "benchmarks/PHASE_13_REAL_SOFTWARE_AND_SERVICE_QUALIFICATION.json"),
            (utavo_audit / "PHASE_14_HELD_OUT_INDEPENDENT_BENCHMARK.json", "benchmarks/PHASE_14_HELD_OUT_INDEPENDENT_BENCHMARK.json"),
            (utavo_audit / "PHASE_15_END_TO_END_PERFORMANCE_BENCHMARK.json", "benchmarks/PHASE_15_END_TO_END_PERFORMANCE_BENCHMARK.json"),
            (utavo_audit / "PHASE_17_CLEAN_INSTALLED_DISTRIBUTION_VERIFICATION.json", "distribution/PHASE_17_CLEAN_INSTALLED_DISTRIBUTION_VERIFICATION.json"),
            (sw_dir / "RETIREMENT_AND_POST_RETIREMENT_PROOF.json", "security/RETIREMENT_AND_POST_RETIREMENT_PROOF.json"),
        ],
    )

    a3 = build_and_verify_archive(
        ulvo_audit / "ULVO_V140_FINAL_OPERATIONAL_ACCEPTANCE_EVIDENCE.zip",
        [
            (ulvo_audit / "PHASE_8_ULVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json", "desktop/PHASE_8_ULVO_DESKTOP_OPERATIONAL_ACCEPTANCE.json"),
            (ulvo_audit / "PHASE_8_ULVO_DESKTOP_LIVE.png", "desktop/PHASE_8_ULVO_DESKTOP_LIVE.png"),
            (ulvo_audit / "PHASE_9_ULVO_TEST_RECONCILIATION.json", "regression/PHASE_9_ULVO_TEST_RECONCILIATION.json"),
            (ulvo_audit / "PHASE_16_RESOURCE_GOVERNANCE_VERIFICATION.json", "governance/PHASE_16_RESOURCE_GOVERNANCE_VERIFICATION.json"),
            (utavo_audit / "PHASE_15_END_TO_END_PERFORMANCE_BENCHMARK.json", "benchmarks/PHASE_15_END_TO_END_PERFORMANCE_BENCHMARK.json"),
        ],
    )

    manifest = {"archives": [a1, a2, a3]}
    (utavo_audit / "FINAL_ARCHIVE_VERIFICATION_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
