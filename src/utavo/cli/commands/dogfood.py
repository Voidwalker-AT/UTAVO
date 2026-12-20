"""CLI commands for UTAVO Dogfood Engine (`utavo dogfood ...`)."""

from __future__ import annotations

import json

import base64
from pathlib import Path
from typing import Optional

import typer

from ...dogfood.models import DogfoodVerdict, get_dogfood_scenario_json_schema
from ...dogfood.service import DogfoodService
from ..main import echo_json

dogfood_app = typer.Typer(help="Operational software dogfooding, scenario governance, and real application qualification", no_args_is_help=True)
scenario_app = typer.Typer(help="Validate, register, list, inspect, and approve dogfood scenarios", no_args_is_help=True)
dogfood_app.add_typer(scenario_app, name="scenario")


def _svc(ctx: typer.Context) -> DogfoodService:
    return DogfoodService(ctx.obj["db"])


@dogfood_app.command("capabilities")
def capabilities_cmd(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
    include_schema: bool = typer.Option(False, "--schema", help="Include full JSON Schema v1"),
) -> None:
    data = _svc(ctx).capabilities()
    if include_schema:
        data["schema"] = get_dogfood_scenario_json_schema()
    if json_output:
        echo_json(data)
        return
    typer.echo(f"UTAVO Dogfood Engine (schema v{data['schema_version']})")
    typer.echo(f"Actions ({len(data['supported_actions'])}): {', '.join(data['supported_actions'])}")
    typer.echo(f"Assertions ({len(data['supported_assertions'])}): {', '.join(data['supported_assertions'])}")
    for p in data["providers"]:
        typer.echo(f"  Provider {p['provider']}: available={p['available']} backends={p['backends']}")


@dogfood_app.command("providers")
def providers_cmd(
    ctx: typer.Context,
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
) -> None:
    provs = _svc(ctx).list_providers()
    if json_output:
        echo_json({"providers": provs})
        return
    for p in provs:
        typer.echo(f"{p['provider']}: available={p['available']} backends={', '.join(p['backends'])}")
        for lim in p.get("limitations", []):
            typer.echo(f"  - {lim}")


@scenario_app.command("validate")
def scenario_validate_cmd(
    ctx: typer.Context,
    scenario_file: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    res = _svc(ctx).validate_scenario_file(scenario_file)
    if json_output:
        echo_json(res)
    else:
        typer.echo(f"Valid: {res.valid} | Scenario: {res.scenario_id} | Hash: {res.scenario_hash}")
        for issue in res.issues:
            typer.echo(f"  [{issue.code}] {issue.path}: {issue.message}")
    if not res.valid:
        raise typer.Exit(code=1)


@scenario_app.command("register")
def scenario_register_cmd(
    ctx: typer.Context,
    scenario_file: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        rec = _svc(ctx).register_scenario_file(scenario_file)
    except Exception as exc:
        if json_output:
            echo_json({"ok": False, "error": str(exc)})
        else:
            typer.echo(f"Registration failed: {exc}", err=True)
        raise typer.Exit(code=1)
    if json_output:
        echo_json(rec)
    else:
        typer.echo(f"Registered scenario '{rec['id']}' ({rec['name']}) hash={rec['scenario_hash'][:12]}")


@scenario_app.command("list")
def scenario_list_cmd(
    ctx: typer.Context,
    project_id: Optional[str] = typer.Option(None, "--project-id"),
    target_product: Optional[str] = typer.Option(None, "--product"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    items = _svc(ctx).list_scenarios(project_id=project_id, target_product=target_product)
    if json_output:
        echo_json({"scenarios": items, "count": len(items)})
        return
    if not items:
        typer.echo("No dogfood scenarios registered.")
        return
    for s in items:
        apr = s.get("approval")
        apr_txt = "APPROVED" if (apr and apr.get("valid") and apr.get("scenario_hash") == s["scenario_hash"]) else "UNAPPROVED"
        typer.echo(f"{s['id']} | {s['target_product']} | {s['interaction_provider']}/{s['runtime_provider']} | {apr_txt} | {s['name']}")


@scenario_app.command("show")
def scenario_show_cmd(
    ctx: typer.Context,
    scenario_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    rec = _svc(ctx).get_scenario(scenario_id)
    if not rec:
        if json_output:
            echo_json({"ok": False, "error": f"Scenario not found: {scenario_id}"})
        else:
            typer.echo(f"Scenario not found: {scenario_id}", err=True)
        raise typer.Exit(code=1)
    if json_output:
        echo_json(rec)
        return
    typer.echo(f"Scenario: {rec['id']} ({rec['name']})")
    typer.echo(f"Target: {rec['target_product']} ({rec['target_kind']})")
    typer.echo(f"Provider: {rec['interaction_provider']} (runtime={rec['runtime_provider']})")
    typer.echo(f"Authority: {rec['authority_level']} | Hash: {rec['scenario_hash']}")
    apr = rec.get("approval")
    typer.echo(f"Approval: {apr['approval_id']} valid={apr['valid']} by={apr['approved_by']}" if apr else "Approval: NONE")


@scenario_app.command("approve")
def scenario_approve_cmd(
    ctx: typer.Context,
    scenario_id: str = typer.Argument(...),
    approved_by: str = typer.Option("local-operator", "--approved-by"),
    notes: str = typer.Option("", "--notes"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        apr = _svc(ctx).approve_scenario(scenario_id, approved_by=approved_by, notes=notes)
    except Exception as exc:
        if json_output:
            echo_json({"ok": False, "error": str(exc)})
        else:
            typer.echo(f"Approval failed: {exc}", err=True)
        raise typer.Exit(code=1)
    if json_output:
        echo_json(apr)
    else:
        typer.echo(f"Approved '{scenario_id}' -> {apr.approval_id} (binding={apr.approval_binding[:12]})")


@dogfood_app.command("run")
def run_cmd(
    ctx: typer.Context,
    scenario_id: str = typer.Argument(...),
    disposable_dir: Optional[Path] = typer.Option(None, "--disposable-dir"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        run = _svc(ctx).run_scenario(scenario_id, disposable_base=disposable_dir)
    except Exception as exc:
        if json_output:
            echo_json({"ok": False, "error": str(exc)})
        else:
            typer.echo(f"Run error: {exc}", err=True)
        raise typer.Exit(code=1)
    if json_output:
        echo_json(run)
    else:
        passed_a = sum(1 for a in run.assertion_results if a.verdict == DogfoodVerdict.PASSED)
        failed_a = sum(1 for a in run.assertion_results if a.verdict == DogfoodVerdict.FAILED)
        blocked_s = sum(1 for s in run.step_results if s.verdict == DogfoodVerdict.BLOCKED)
        typer.echo(f"Run: {run.run_id} | Scenario: {run.scenario_name} ({run.scenario_id})")
        typer.echo(f"Target: {run.target_product} {run.target_version or ''} | Provider: {run.provider_identity.interaction_provider}/{run.provider_identity.runtime_provider}")
        typer.echo(f"Steps: {len(run.step_results)} (blocked={blocked_s}) | Assertions: {passed_a} passed, {failed_a} failed")
        typer.echo(f"Evidence: {run.evidence_dir}")
        typer.echo(f"Cleanup: {'OK' if run.cleanup_receipt.succeeded else 'FAILED'} | Final Verdict: {run.verdict.value}")
        for err in run.errors:
            typer.echo(f"  Error: {err}")
    # F06-UTAVO-04: Validate all 4 dimensions independently rather than trusting overall summary alone
    _fdv = run.four_dimension_verdict or {}
    _overall_4d = _fdv.get("overall_qualification_status")
    _pass_dim_vals = {"VERIFIED_PASS", "COMPLETE_WITH_WARNINGS", "PASSED"}
    _dims_ok = True
    _dims_map = _fdv.get("dimensions") if isinstance(_fdv.get("dimensions"), dict) else _fdv
    for _aliases in (
        ("behavior", "behavior_verdict", "behavioral_verdict"),
        ("environment", "environment_verdict", "safety_containment_verdict"),
        ("evidence", "evidence_verdict", "evidence_integrity_verdict"),
        ("cleanup", "cleanup_verdict"),
    ):
        _present = []
        for _k in _aliases:
            _raw_v = _dims_map.get(_k)
            if _raw_v is not None:
                if isinstance(_raw_v, dict):
                    _raw_v = _raw_v.get("status") or _raw_v.get("verdict")
                _present.append(str(_raw_v).upper())
        if not _present or len(set(_present)) > 1 or any(v not in _pass_dim_vals for v in _present):
            _dims_ok = False
            break
    _cleanup_receipt_ok = bool(getattr(run, "cleanup_receipt", None) is None or run.cleanup_receipt.succeeded)
    if (
        run.verdict != DogfoodVerdict.PASSED
        or _overall_4d not in ("VERIFIED_PASS", "COMPLETE_WITH_WARNINGS")
        or not _dims_ok
        or not _cleanup_receipt_ok
    ):
        raise typer.Exit(code=1)


@dogfood_app.command("run-list")
def run_list_cmd(
    ctx: typer.Context,
    scenario_id: Optional[str] = typer.Option(None, "--scenario-id"),
    project_id: Optional[str] = typer.Option(None, "--project-id"),
    limit: int = typer.Option(50, "--limit"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    runs = _svc(ctx).list_runs(scenario_id=scenario_id, project_id=project_id, limit=limit)
    if json_output:
        echo_json({"runs": runs, "count": len(runs)})
        return
    if not runs:
        typer.echo("No dogfood runs found.")
        return
    for r in runs:
        typer.echo(f"{r['run_id']} | {r['scenario_id']} | {r['verdict']} | {r['duration_ms']:.1f}ms | {r['started_at']}")


@dogfood_app.command("run-show")
def run_show_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    run = _svc(ctx).get_run(run_id)
    if not run:
        if json_output:
            echo_json({"ok": False, "error": f"Run not found: {run_id}"})
        else:
            typer.echo(f"Run not found: {run_id}", err=True)
        raise typer.Exit(code=1)
    if json_output:
        echo_json(run)
        return
    typer.echo(f"Run {run.run_id} | {run.scenario_id} | Verdict: {run.verdict.value} | Duration: {run.duration_ms:.1f}ms")
    for s in run.step_results:
        typer.echo(f"  Step {s.step_id} ({s.action}): {s.verdict.value} ({s.duration_ms:.1f}ms)")
    for a in run.assertion_results:
        typer.echo(f"  Assertion {a.assertion_id} ({a.type}): {a.verdict.value} — {a.message}")


@dogfood_app.command("cancel")
def cancel_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    res = _svc(ctx).cancel_run(run_id)
    if json_output:
        echo_json(res)
    else:
        typer.echo(f"Cancel requested for {run_id}: signalled={res['cancel_signalled']}")


@dogfood_app.command("evidence")
def evidence_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    screenshot_base64: Optional[str] = typer.Option(None, "--screenshot-base64", help="Return base64 PNG for a specific screenshot step_id"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    try:
        ev = _svc(ctx).get_evidence(run_id)
    except Exception as exc:
        if json_output:
            echo_json({"ok": False, "error": str(exc)})
        else:
            typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    if screenshot_base64:
        for s in ev["screenshots"]:
            if s["step_id"] == screenshot_base64 and Path(s["file_path"]).is_file():
                ev["screenshot_data_url"] = "data:image/png;base64," + base64.b64encode(Path(s["file_path"]).read_bytes()).decode("ascii")
                break
    if json_output:
        echo_json(ev)
        return
    typer.echo(f"Evidence for {run_id} ({ev['verdict']}): {ev['evidence_dir']}")
    typer.echo(f"Artifacts: {len(ev['artifacts'])} | Screenshots: {len(ev['screenshots'])}")


@dogfood_app.command("compare")
def compare_cmd(
    ctx: typer.Context,
    run_a: str = typer.Argument(...),
    run_b: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    cmp = _svc(ctx).compare_runs(run_a, run_b)
    if json_output:
        echo_json(cmp)
        return
    typer.echo(f"Compare {run_a} vs {run_b}: {cmp.summary} (delta={cmp.duration_delta_ms}ms)")


@dogfood_app.command("export")
def export_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    res = _svc(ctx).export_run(run_id, output_zip=output)
    if json_output:
        echo_json(res)
    else:
        typer.echo(f"Exported {run_id} -> {res['zip_path']} ({res['member_count']} files, sha256={res['sha256']})")


@dogfood_app.command("timeline")
def timeline_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    tl = _svc(ctx).get_timeline(run_id)
    if json_output:
        echo_json(tl)
        return
    typer.echo(f"Timeline for {run_id} ({tl['verdict']}): {len(tl['events'])} events, {len(tl['steps'])} steps")
    for ev in tl["events"][:25]:
        typer.echo(f"  [{ev['seq']:03d}] {ev['elapsed_ms']:8.1f}ms {ev['event_type']} step={ev.get('step_id') or '-'}")


@dogfood_app.command("audit")
def audit_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(...),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    res = _svc(ctx).audit_run(run_id)
    if json_output:
        echo_json(res)
        return
    typer.echo(f"Audit for {run_id}: status={res['status']} complete={res['complete']} errors={res['error_count']} warnings={res['warning_count']}")


@dogfood_app.command("run-status")
def run_status_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Dogfood run ID."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Inspect durable lifecycle status, worker liveness, and action journal for a run."""
    st = _svc(ctx).get_run_status(run_id)
    if st is None:
        typer.echo(f"Dogfood run lifecycle not found: {run_id}", err=True)
        raise typer.Exit(code=1)
    if json_out:
        typer.echo(json.dumps(st, indent=2))
    else:
        typer.echo(f"{run_id}: state={st['lifecycle_state']} cleanup={st['cleanup_state']} worker_alive={st['worker_alive']} needs_reconciliation={st['needs_reconciliation']}")


@dogfood_app.command("active-runs")
def active_runs_cmd(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """List active or reconciliation-required dogfood runs."""
    items = _svc(ctx).list_active_runs()
    if json_out:
        typer.echo(json.dumps({"active_runs": items, "count": len(items)}, indent=2))
    else:
        typer.echo(f"Active/pending dogfood runs: {len(items)}")
        for item in items:
            typer.echo(f"  {item['run_id']}  state={item['lifecycle_state']}  worker_alive={item['worker_alive']}  needs_reconciliation={item['needs_reconciliation']}")


@dogfood_app.command("reattach")
def reattach_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Dogfood run ID."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Reattach read-only to a persisted or active dogfood run without auto-replaying actions."""
    try:
        res = _svc(ctx).reattach_run(run_id)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
    else:
        st = res.get("status") or {}
        typer.echo(f"Reattached to {run_id}: state={st.get('lifecycle_state')} auto_replayed=False")


@dogfood_app.command("reconcile")
def reconcile_cmd(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="Dogfood run ID."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON output."),
) -> None:
    """Conservatively reconcile an interrupted dogfood run without replaying side effects."""
    res = _svc(ctx).reconcile_run(run_id)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
    else:
        typer.echo(f"Reconcile {run_id}: reconciled={res.get('reconciled')} state={res.get('new_lifecycle_state', res.get('status'))}")

