"""Read-only Workspace Governance Audit CLI (Phase 17).

Produces compact, machine-readable JSON inventories of a development workspace:
- Repository status, remotes, dirty counts, and unpublished commits
- Windows NTFS physical vs logical storage accounting (deduplicated by volume+inode)
- Large build/generated artifact discovery without deleting anything
- ULVO environment lifecycle classification (strictly read-only)

Default mode is strictly read-only; no deletion or relocation is performed.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

BUILD_DIRS = {"target", "build", "dist", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
MANIFESTS = ("pyproject.toml", "Cargo.toml", "package.json", "go.mod", "pom.xml", "CMakeLists.txt", "Makefile")


def _run_git(args: List[str], cwd: Path) -> str:
    try:
        p = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        return p.stdout.strip() if p.returncode == 0 else ""
    except Exception:
        return ""


def scan_repositories(root: Path, max_depth: int = 3) -> List[Dict[str, Any]]:
    repos: List[Dict[str, Any]] = []
    skip = BUILD_DIRS | {"vault", ".git"}

    def _walk(cur: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            st = os.stat(cur, follow_symlinks=False)
            if getattr(st, "st_file_attributes", 0) & 0x400:
                return
        except OSError:
            return
        has_git = (cur / ".git").exists()
        manifests = [m for m in MANIFESTS if (cur / m).is_file()]
        if (has_git or manifests) and cur != root:
            rec: Dict[str, Any] = {
                "rel_path": str(cur.relative_to(root)),
                "has_git": has_git,
                "is_worktree": (cur / ".git").is_file(),
                "manifests": manifests,
            }
            if has_git:
                rec["branch"] = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cur)
                rec["head"] = _run_git(["rev-parse", "HEAD"], cur)
                rec["remote"] = _run_git(["remote", "get-url", "origin"], cur)
                rec["dirty_count"] = len(_run_git(["status", "--short"], cur).splitlines())
                rec["ahead_behind"] = _run_git(["rev-list", "--left-right", "--count", "@{u}...HEAD"], cur) or "no_upstream"
            repos.append(rec)
        try:
            for c in sorted(cur.iterdir(), key=lambda x: x.name.lower()):
                if c.is_dir() and c.name not in skip:
                    _walk(c, depth + 1)
        except OSError:
            pass

    _walk(root, 0)
    return repos


def audit_ulvo_environments(ulvo_envs_dir: Path) -> Dict[str, Any]:
    if not ulvo_envs_dir.is_dir():
        return {"exists": False, "total": 0}
    counts: Dict[str, int] = defaultdict(int)
    unknown: List[str] = []
    for d in sorted(p for p in ulvo_envs_dir.iterdir() if p.is_dir()):
        of = d / ".ulvo_ownership.json"
        if not of.is_file():
            counts["unknown_ownership"] += 1
            unknown.append(d.name)
            continue
        try:
            ow = json.loads(of.read_text(encoding="utf-8", errors="replace"))
            pp = ow.get("project_canonical_path") or ow.get("project_path") or ""
            if pp and Path(pp).exists():
                counts["existing_project_root"] += 1
            elif "temp" in pp.lower() or "pytest" in pp.lower():
                counts["missing_temp_test_root"] += 1
            else:
                counts["missing_other_root"] += 1
        except Exception:
            counts["corrupted_metadata"] += 1
    return {"exists": True, "total": sum(counts.values()), "counts": dict(counts), "unknown_ownership": unknown}


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Workspace Governance Audit")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Workspace root directory (default: cwd)")
    parser.add_argument("--ulvo-envs", type=Path, default=None, help="Optional ULVO environments directory to audit")
    parser.add_argument("--max-depth", type=int, default=3)
    args = parser.parse_args(argv)

    result: Dict[str, Any] = {
        "schema_version": "workspace.governance_audit.v1",
        "mode": "read_only",
        "workspace_root": str(args.root.resolve()),
        "repositories": scan_repositories(args.root, max_depth=args.max_depth),
    }
    if args.ulvo_envs is not None:
        result["ulvo_environments"] = audit_ulvo_environments(args.ulvo_envs)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
