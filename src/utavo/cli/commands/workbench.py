"""CLI commands for the UTAVO Universal Testing Workbench (architecture, modules, custom tests, scoping, policy, backlog)."""

from __future__ import annotations

import json
from typing import List, Optional

import typer

from ...persistence.database import Database
from ...workbench import (
    AutomationPreset,
    CustomTestSpec,
    CustomTestType,
    MappingOrigin,
    ModuleKind,
    ModuleNode,
    ScopeKind,
    WorkbenchService,
)

workbench_app = typer.Typer(
    name="workbench",
    help="Editable architecture/module mapping, custom test validation, scoped planning, automation policy, and backlog",
    no_args_is_help=True,
)


def _echo_json(obj: object) -> None:
    payload = obj.model_dump(mode="json") if hasattr(obj, "model_dump") else obj
    typer.echo(json.dumps(payload, indent=2, ensure_ascii=True))


def _svc(ctx: typer.Context) -> WorkbenchService:
    db: Database = ctx.obj["db"]
    return WorkbenchService(db)


@workbench_app.command("arch-discover")
def arch_discover(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    origin: str = typer.Option("auto", "--origin", help="auto | assisted | manual | imported"),
    json_output: bool = typer.Option(True, "--json/--no-json", help="Emit structured JSON"),
) -> None:
    rev = _svc(ctx).discover_architecture(project_id, origin=MappingOrigin(origin))
    if json_output:
        _echo_json(rev)
    else:
        typer.echo(f"Revision {rev.revision_number} ({rev.id}): {len(rev.modules)} module(s), purpose={rev.product_purpose}")


@workbench_app.command("arch-show")
def arch_show(
    ctx: typer.Context,
    project_id: str = typer.Argument(..., help="Registered project UUID"),
    json_output: bool = typer.Option(True, "--json/--no-json"),
) -> None:
    rev = _svc(ctx).get_latest_architecture(project_id)
    if rev is None:
        typer.echo(json.dumps({"ok": False, "error": "No architecture revision found."}))
        raise typer.Exit(code=1)
    if json_output:
        _echo_json(rev)
    else:
        typer.echo(f"Revision {rev.revision_number}: {len(rev.modules)} module(s)")


@workbench_app.command("module-create")
def module_create(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    name: str = typer.Argument(...),
    kind: str = typer.Option("subsystem", "--kind"),
    binding: List[str] = typer.Option([], "--binding", help="Relative source path binding"),
    description: str = typer.Option("", "--description"),
) -> None:
    node = ModuleNode(name=name, kind=ModuleKind(kind), source_bindings=list(binding), description=description)
    rev = _svc(ctx).create_module(project_id, node)
    _echo_json(rev)


@workbench_app.command("test-create")
def test_create(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    name: str = typer.Argument(...),
    test_type: str = typer.Option("declarative", "--type"),
    scope: str = typer.Option("module", "--scope"),
    module_id: List[str] = typer.Option([], "--module"),
    command: Optional[str] = typer.Option(None, "--command"),
    expected_json: str = typer.Option('{"exit_code": 0}', "--expected"),
) -> None:
    spec = CustomTestSpec(
        project_id=project_id,
        name=name,
        test_type=CustomTestType(test_type),
        target_scope=scope,
        module_ids=list(module_id),
        command_or_script=command,
        expected_observations=json.loads(expected_json),
    )
    created = _svc(ctx).create_custom_test(spec)
    _echo_json(created)


@workbench_app.command("test-list")
def test_list(ctx: typer.Context, project_id: str = typer.Argument(...)) -> None:
    specs = _svc(ctx).list_custom_tests(project_id)
    _echo_json([s.model_dump(mode="json") for s in specs])


@workbench_app.command("test-validate")
def test_validate(ctx: typer.Context, test_id: str = typer.Argument(...)) -> None:
    rep = _svc(ctx).validate_custom_test(test_id)
    _echo_json(rep)


@workbench_app.command("test-approve")
def test_approve(
    ctx: typer.Context,
    test_id: str = typer.Argument(...),
    approved_by: str = typer.Option("operator", "--approved-by"),
) -> None:
    spec = _svc(ctx).approve_custom_test(test_id, approved_by=approved_by)
    _echo_json(spec)


@workbench_app.command("scope-plan")
def scope_plan(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    scope: str = typer.Option("whole_product", "--scope"),
    module_id: List[str] = typer.Option([], "--module"),
) -> None:
    prop = _svc(ctx).resolve_scoped_plan(project_id, scope, module_ids=list(module_id))
    _echo_json(prop)


@workbench_app.command("policy-get")
def policy_get(ctx: typer.Context, project_id: str = typer.Argument(...)) -> None:
    _echo_json(_svc(ctx).get_automation_policy(project_id))


@workbench_app.command("policy-set")
def policy_set(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    preset: str = typer.Option("assisted", "--preset", help="manual | assisted | automatic"),
) -> None:
    pol = _svc(ctx).set_automation_policy(project_id, AutomationPreset(preset))
    _echo_json(pol)


@workbench_app.command("backlog")
def backlog(ctx: typer.Context, project_id: str = typer.Argument(...)) -> None:
    items = _svc(ctx).generate_improvement_backlog(project_id)
    _echo_json([i.model_dump(mode="json") for i in items])


@workbench_app.command("test-run")
def test_run(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    test_id: str = typer.Argument(...),
    timeout: int = typer.Option(60, "--timeout"),
    explicit_authorization: bool = typer.Option(False, "--explicit-authorization"),
) -> None:
    res = _svc(ctx).execute_custom_test(
        project_id,
        test_id,
        timeout_seconds=timeout,
        explicit_authorization=explicit_authorization,
    )
    _echo_json(res)


@workbench_app.command("plan-run")
def plan_run(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    scope: str = typer.Option("single_module", "--scope"),
    module_id: List[str] = typer.Option([], "--module"),
    test_id: List[str] = typer.Option([], "--test"),
    timeout: int = typer.Option(60, "--timeout"),
    approved_plan_hash: Optional[str] = typer.Option(None, "--approved-plan-hash"),
) -> None:
    res = _svc(ctx).execute_scoped_plan(
        project_id,
        scope,
        module_ids=list(module_id),
        test_ids=list(test_id),
        timeout_seconds=timeout,
        approved_plan_hash=approved_plan_hash,
    )
    _echo_json(res)


@workbench_app.command("run-get")
def run_get(ctx: typer.Context, run_id: str = typer.Argument(...)) -> None:
    _echo_json(_svc(ctx).get_workbench_run(run_id))


@workbench_app.command("run-list")
def run_list(
    ctx: typer.Context,
    project_id: str = typer.Argument(...),
    limit: int = typer.Option(50, "--limit"),
) -> None:
    _echo_json(_svc(ctx).list_workbench_runs(project_id, limit=limit))


@workbench_app.command("run-compare")
def run_compare(
    ctx: typer.Context,
    run_id_a: str = typer.Argument(...),
    run_id_b: str = typer.Argument(...),
) -> None:
    _echo_json(_svc(ctx).compare_workbench_runs(run_id_a, run_id_b))
