"""Operational verification tests for Phases 10-12: scanner resilience, multi-architecture discovery, and real custom/scoped test execution."""

from pathlib import Path
from uuid import uuid4

from utavo.discovery.engine import DiscoveryEngine
from utavo.gateway.contracts import OPERATION_SCHEMAS
from utavo.gateway.service import AgentGateway
from utavo.mcp.server import UtavoMcpServer
from utavo.models.project import Project
from utavo.persistence.database import Database
from utavo.persistence.repositories.project_repository import ProjectRepository
from utavo.workbench.models import CustomTestSpec, CustomTestType, ScopeKind
from utavo.workbench.service import WorkbenchService


def _register(db: Database, root: Path, name: str) -> str:
    repo = ProjectRepository(db)
    proj = Project(id=uuid4(), name=name, path=str(root))
    repo.create(proj)
    return str(proj.id)


def test_scanner_excludes_target_and_detects_python_manifest_first(tmp_path: Path) -> None:
    proj = tmp_path / "hybrid_repo"
    (proj / "apps" / "desk" / "src-tauri" / "target" / "debug").mkdir(parents=True)
    # Create heavy noise inside target/ that should be excluded
    for i in range(20):
        (proj / "apps" / "desk" / "src-tauri" / "target" / "debug" / f"obj_{i}.rs").write_text("fn main() {}\n", encoding="utf-8")
    (proj / "pyproject.toml").write_text('[project]\nname = "hybrid"\nversion = "0.1.0"\n', encoding="utf-8")
    (proj / "src" / "hybrid").mkdir(parents=True)
    (proj / "src" / "hybrid" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "src" / "hybrid" / "app.py").write_text("def run(): return 1\n", encoding="utf-8")

    snap = DiscoveryEngine().analyze(proj)
    assert "Python" in snap.language_names
    assert not snap.incomplete


def test_multi_architecture_logical_module_discovery(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = WorkbenchService(db)

    # 1. TypeScript src/* layout (like AI-Bridge / local_ai_workflow)
    ts_repo = tmp_path / "ts_repo"
    (ts_repo / "src" / "bridge").mkdir(parents=True)
    (ts_repo / "src" / "bridge" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (ts_repo / "src" / "protocol").mkdir(parents=True)
    (ts_repo / "src" / "protocol" / "msg.ts").write_text("export type M = string;\n", encoding="utf-8")
    (ts_repo / "package.json").write_text('{"name":"ts-repo"}', encoding="utf-8")
    ts_pid = _register(db, ts_repo, "ts_repo")
    ts_arch = svc.discover_architecture(ts_pid)
    ts_names = {m.name for m in ts_arch.modules}
    assert {"bridge", "protocol"}.issubset(ts_names)

    # 2. .NET src/*.csproj layout (like WorkCtlNext)
    dn_repo = tmp_path / "dn_repo"
    (dn_repo / "src" / "WorkCtl").mkdir(parents=True)
    (dn_repo / "src" / "WorkCtl" / "WorkCtl.csproj").write_text("<Project />", encoding="utf-8")
    (dn_repo / "src" / "WorkCtl" / "Program.cs").write_text("class P {}", encoding="utf-8")
    dn_pid = _register(db, dn_repo, "dn_repo")
    dn_arch = svc.discover_architecture(dn_pid)
    assert any(m.name == "WorkCtl" for m in dn_arch.modules)
    assert "C#" in dn_arch.languages

    # 3. Top-level server/ layout (like NexusNode)
    srv_repo = tmp_path / "srv_repo"
    (srv_repo / "server").mkdir(parents=True)
    (srv_repo / "server" / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (srv_repo / "server" / "routes.py").write_text("x = 1\n", encoding="utf-8")
    srv_pid = _register(db, srv_repo, "srv_repo")
    srv_arch = svc.discover_architecture(srv_pid)
    assert any(m.name == "server" for m in srv_arch.modules)


def test_operational_custom_test_and_scoped_plan_execution(tmp_path: Path) -> None:
    db = Database(tmp_path / "utavo.db")
    svc = WorkbenchService(db)

    repo = tmp_path / "exec_repo"
    (repo / "src" / "demo" / "alpha").mkdir(parents=True)
    (repo / "src" / "demo" / "beta").mkdir(parents=True)
    (repo / "src" / "demo" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "demo" / "alpha" / "__init__.py").write_text("def ok(): return 42\n", encoding="utf-8")
    (repo / "src" / "demo" / "beta" / "__init__.py").write_text("def other(): return 7\n", encoding="utf-8")

    pid = _register(db, repo, "exec_repo")
    arch = svc.discover_architecture(pid)
    alpha_mod = next(m for m in arch.modules if "alpha" in m.name)
    beta_mod = next(m for m in arch.modules if "beta" in m.name)

    # Create passing custom test bound to alpha
    spec = svc.create_custom_test(
        CustomTestSpec(
            project_id=pid,
            name="alpha-smoke",
            test_type=CustomTestType.PROJECT_NATIVE,
            module_ids=[alpha_mod.id],
            command_or_script='python -c "print(42)"',
            expected_observations={"exit_code": 0, "stdout_contains": "42"},
        )
    )
    # Must block before approval
    blocked = svc.execute_custom_test(pid, spec.id)
    assert blocked["verdict"] == "BLOCKED"

    # Approve and execute
    svc.approve_custom_test(spec.id, approved_by="operator")
    passed = svc.execute_custom_test(pid, spec.id)
    assert passed["verdict"] == "VERIFIED_PASS"
    assert passed["exit_code"] == 0
    assert "42" in passed["stdout"]

    # Execute scoped single-module plan and verify untested module accounting
    plan_res = svc.execute_scoped_plan(pid, ScopeKind.SINGLE_MODULE, module_ids=[alpha_mod.id])
    assert plan_res["overall_verdict"] == "VERIFIED_PASS"
    assert plan_res["module_pass_implies_whole_product_pass"] is False
    assert beta_mod.id in plan_res["untested_module_ids"]

    # Gateway / MCP parity check
    gw = AgentGateway(db)
    mcp = UtavoMcpServer(gateway=gw, allow_execution=True)
    assert set(OPERATION_SCHEMAS.keys()) == set(mcp._tools.keys())
    assert "execute_custom_test" in OPERATION_SCHEMAS
    assert "execute_scoped_plan" in OPERATION_SCHEMAS
