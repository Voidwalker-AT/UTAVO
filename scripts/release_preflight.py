"""Fail-closed release preflight for UTAVO (version alignment & CI workflow integrity)."""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys


def _extract_regex(path: pathlib.Path, pattern: str) -> str | None:
    if not path.is_file():
        return None
    m = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    return m.group(1) if m else None


def check_version_alignment(repo_root: pathlib.Path, git_ref: str = "") -> tuple[bool, dict]:
    versions: dict[str, str | None] = {
        "pyproject.toml": _extract_regex(repo_root / "pyproject.toml", r'^version\s*=\s*"([^"]+)"'),
        "apps/utavo-desktop/package.json": _extract_regex(
            repo_root / "apps/utavo-desktop/package.json", r'"version"\s*:\s*"([^"]+)"'
        ),
        "apps/utavo-desktop/src-tauri/Cargo.toml": _extract_regex(
            repo_root / "apps/utavo-desktop/src-tauri/Cargo.toml", r'^version\s*=\s*"([^"]+)"'
        ),
        "apps/utavo-desktop/src-tauri/tauri.conf.json": _extract_regex(
            repo_root / "apps/utavo-desktop/src-tauri/tauri.conf.json", r'"version"\s*:\s*"([^"]+)"'
        ),
        "installer/utavo_installer.iss": _extract_regex(
            repo_root / "installer/utavo_installer.iss", r'#define\s+AppVersion\s+"([^"]+)"'
        ),
    }
    reasons: list[str] = []
    missing = [k for k, v in versions.items() if not v]
    if missing:
        reasons.append(f"missing_version_declarations:{','.join(missing)}")
    unique = {v for v in versions.values() if v}
    if len(unique) != 1:
        reasons.append(f"version_mismatch:{sorted(unique)}")
    canonical = next(iter(unique)) if len(unique) == 1 else None
    if git_ref.startswith("refs/tags/v") and canonical:
        tag_ver = git_ref.removeprefix("refs/tags/v")
        if not tag_ver.startswith(canonical):
            reasons.append(f"tag_version_mismatch:tag={tag_ver}!=canonical={canonical}")
    return len(reasons) == 0, {
        "ok": len(reasons) == 0,
        "canonical_version": canonical,
        "versions": versions,
        "reasons": reasons,
    }


def check_workflow_integrity(workflow_path: pathlib.Path) -> tuple[bool, dict]:
    reasons: list[str] = []
    if not workflow_path.is_file():
        return False, {"ok": False, "reasons": [f"workflow_missing:{workflow_path}"]}
    text = workflow_path.read_text(encoding="utf-8")

    # Publish job must only run on release tags, never on workflow_dispatch or branch push
    if "publish-github-release:" not in text:
        reasons.append("missing_publish_job")
    else:
        pub_section = text.split("publish-github-release:", 1)[1]
        if "if: startsWith(github.ref, 'refs/tags/v')" not in pub_section:
            reasons.append("publish_job_not_tag_gated")
        for req_need in ("build-artifacts", "standalone-verify", "ulvo-verify", "linux-native-cli-verify"):
            if req_need not in pub_section:
                reasons.append(f"publish_job_missing_need:{req_need}")
        if "SHA256SUMS.txt" not in pub_section:
            reasons.append("publish_job_missing_sha256_reverification")

    # Mandatory jobs must not use continue-on-error: true
    if "continue-on-error: true" in text:
        reasons.append("forbidden_continue_on_error_in_mandatory_workflow")

    # JUnit uploads must fail closed if missing
    if "if-no-files-found: warn" in text:
        reasons.append("non_blocking_junit_upload_warn")

    # Must invoke verify_ci_junit_gate.py
    if "verify_ci_junit_gate.py" not in text:
        reasons.append("missing_ci_junit_gate")

    return len(reasons) == 0, {"ok": len(reasons) == 0, "reasons": reasons}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed UTAVO release preflight")
    ap.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    ap.add_argument("--git-ref", default="")
    args = ap.parse_args(argv)

    v_ok, v_rep = check_version_alignment(args.repo_root, git_ref=args.git_ref)
    w_ok, w_rep = check_workflow_integrity(args.repo_root / ".github/workflows/release.yml")
    ok = v_ok and w_ok
    print(json.dumps({"ok": ok, "version_alignment": v_rep, "workflow_integrity": w_rep}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
