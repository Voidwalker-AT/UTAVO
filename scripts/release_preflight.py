"""Fail-closed structural release preflight for UTAVO (exact version/tag & YAML workflow integrity)."""
from __future__ import annotations

import argparse
import json
import pathlib
import re

import yaml


def _extract_regex(path: pathlib.Path, pattern: str) -> str | None:
    if not path.is_file():
        return None
    m = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    return m.group(1) if m else None


def _tag_matches_version(tag_ver: str, canonical: str) -> bool:
    return tag_ver == canonical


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
        if not _tag_matches_version(tag_ver, canonical):
            reasons.append(f"tag_version_mismatch:tag={tag_ver}!=canonical={canonical}")
    return len(reasons) == 0, {
        "ok": len(reasons) == 0,
        "canonical_version": canonical,
        "versions": versions,
        "reasons": reasons,
    }


def _is_disabled_if(val: object) -> bool:
    if val is False:
        return True
    if isinstance(val, str):
        norm = val.strip().lower().replace(" ", "")
        if norm in {"false", "${{false}}", "0", "never"}:
            return True
    return False


def _has_real_command(run_text: str, marker: str) -> bool:
    if marker == "actions/upload-artifact" or marker == "actions/download-artifact" or marker == "SHA256SUMS.txt" or marker == "utavo_installer.iss" or marker == "ulvo_installer.iss" or marker == "test_ulvo_packaging_contract.py" or marker == "LASTEXITCODE":
        return marker in run_text
    for raw in run_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith(("echo ", "write-host ", "write-output ", "printf ", "rem ", "::")):
            continue
        if marker in line:
            return True
    return False


def _job_run_text(job: dict) -> str:
    parts = []
    for step in job.get("steps") or []:
        if isinstance(step, dict):
            if step.get("run"):
                parts.append(str(step["run"]))
            if step.get("uses"):
                parts.append(f"USES:{step['uses']}")
    return "\n".join(parts)


def check_workflow_integrity(workflow_path: pathlib.Path) -> tuple[bool, dict]:
    reasons: list[str] = []
    if not workflow_path.is_file():
        return False, {"ok": False, "reasons": [f"workflow_missing:{workflow_path}"]}
    try:
        doc = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"ok": False, "reasons": [f"workflow_yaml_invalid:{exc}"]}
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return False, {"ok": False, "reasons": ["workflow_missing_jobs_map"]}

    jobs: dict = doc["jobs"]
    req_verify_jobs = ("build-artifacts", "standalone-verify", "ulvo-verify", "linux-native-cli-verify")

    for jname in (*req_verify_jobs, "publish-github-release"):
        if jname not in jobs or not isinstance(jobs[jname], dict):
            reasons.append(f"missing_required_job:{jname}")

    # Check mandatory jobs for continue-on-error and non-blocking junit uploads
    for jname, jdef in jobs.items():
        if not isinstance(jdef, dict):
            continue
        if _is_disabled_if(jdef.get("if")):
            reasons.append(f"forbidden_disabled_job_if:{jname}")
        if jdef.get("continue-on-error") is True:
            reasons.append(f"forbidden_continue_on_error:{jname}")
            if "forbidden_continue_on_error_in_mandatory_workflow" not in reasons:
                reasons.append("forbidden_continue_on_error_in_mandatory_workflow")
        for step in jdef.get("steps") or []:
            if not isinstance(step, dict):
                continue
            if step.get("continue-on-error") is True:
                reasons.append(f"forbidden_step_continue_on_error:{jname}")
                if "forbidden_continue_on_error_in_mandatory_workflow" not in reasons:
                    reasons.append("forbidden_continue_on_error_in_mandatory_workflow")
            w = step.get("with")
            if isinstance(w, dict) and str(w.get("if-no-files-found", "")).strip().lower() == "warn":
                reasons.append(f"non_blocking_artifact_upload_warn:{jname}")
                if "non_blocking_junit_upload_warn" not in reasons:
                    reasons.append("non_blocking_junit_upload_warn")

    # Verify genuine steps in each mandatory job (rejects placeholder jobs)
    if isinstance(jobs.get("build-artifacts"), dict):
        bt = _job_run_text(jobs["build-artifacts"])
        for marker, code in (
            ("python -m build", "build_job_missing_python_build"),
            ("cargo build --release", "build_job_missing_desktop_build"),
            ("utavo_installer.iss", "build_job_missing_installer_build"),
            ("verify_ci_junit_gate.py", "build_job_missing_junit_gate"),
            ("SHA256SUMS.txt", "build_job_missing_sha256_manifest"),
            ("actions/upload-artifact", "build_job_missing_artifact_upload"),
        ):
            if not _has_real_command(bt, marker):
                reasons.append(code)

    if isinstance(jobs.get("standalone-verify"), dict):
        st = _job_run_text(jobs["standalone-verify"])
        for marker, code in (
            ("actions/download-artifact", "standalone_job_missing_artifact_download"),
            ("SHA256SUMS.txt", "standalone_job_missing_sha256_verify"),
            ("pytest", "standalone_job_missing_pytest"),
            ("verify_ci_junit_gate.py", "standalone_job_missing_junit_gate"),
        ):
            if not _has_real_command(st, marker):
                reasons.append(code)

    if isinstance(jobs.get("ulvo-verify"), dict):
        ut = _job_run_text(jobs["ulvo-verify"])
        for marker, code in (
            ("actions/download-artifact", "ulvo_job_missing_artifact_download"),
            ("SHA256SUMS.txt", "ulvo_job_missing_sha256_verify"),
            ("pytest", "ulvo_job_missing_pytest"),
            ("verify_ci_junit_gate.py", "ulvo_job_missing_junit_gate"),
        ):
            if not _has_real_command(ut, marker):
                reasons.append(code)

    if isinstance(jobs.get("linux-native-cli-verify"), dict):
        lt = _job_run_text(jobs["linux-native-cli-verify"])
        for marker, code in (
            ("actions/download-artifact", "linux_job_missing_artifact_download"),
            ("sha256sum", "linux_job_missing_sha256_verify"),
            ("pytest", "linux_job_missing_pytest"),
            ("verify_ci_junit_gate.py", "linux_job_missing_junit_gate"),
        ):
            if not _has_real_command(lt, marker):
                reasons.append(code)

    # Strict publish job policy (exact condition, exact needs, artifact re-verification)
    pub = jobs.get("publish-github-release")
    if isinstance(pub, dict):
        cond = str(pub.get("if") or "").strip()
        if cond != "startsWith(github.ref, 'refs/tags/v')":
            reasons.append(f"publish_job_invalid_if_condition:{cond}")
            reasons.append("publish_job_not_tag_gated")
        needs = pub.get("needs")
        needs_set = {needs} if isinstance(needs, str) else (set(needs) if isinstance(needs, list) else set())
        for req_need in req_verify_jobs:
            if req_need not in needs_set:
                reasons.append(f"publish_job_missing_need:{req_need}")
        pt = _job_run_text(pub)
        if "SHA256SUMS.txt" not in pt:
            reasons.append("publish_job_missing_sha256_reverification")
        if "actions/download-artifact" not in pt:
            reasons.append("publish_job_missing_artifact_download")

    return len(reasons) == 0, {"ok": len(reasons) == 0, "reasons": reasons}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed structural UTAVO release preflight")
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
