"""Reproducible Phases 13, 14 & 15 Qualification, Held-Out Benchmark, and E2E Performance Runner."""

from __future__ import annotations

import json
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from utavo.discovery.blackbox import inspect_blackbox_executable, inspect_windows_service_readonly
from utavo.discovery.onboarding import inspect_project_for_onboarding
from utavo.execution.safety_authority import (
    DisposableHttpServiceFixture,
    TargetClass,
    evaluate_execution_authority,
)
from utavo.security import AssessmentStatus, assess_repository_security


def main() -> None:
    audit = pathlib.Path(r"E:\Workspace\Audits\UTAVO\Stable")
    audit.mkdir(parents=True, exist_ok=True)

    # === PHASE 13: REAL SOFTWARE & WINDOWS SERVICE QUALIFICATION ===
    svc_spooler = inspect_windows_service_readonly("Spooler").model_dump(mode="json")
    svc_eventlog = inspect_windows_service_readonly("EventLog").model_dump(mode="json")
    svc_deny = evaluate_execution_authority(
        TargetClass.WINDOWS_SERVICE_READONLY, "Spooler", "stop", ["stop", "Spooler"]
    ).model_dump(mode="json")

    fixture = DisposableHttpServiceFixture("utavo-phase13-fixture")
    f_start = fixture.start()
    with urllib.request.urlopen(f"http://127.0.0.1:{fixture.port}/health", timeout=3) as resp:
        f_health_status = resp.status
        f_health_body = json.loads(resp.read().decode("utf-8"))
    f_stop = fixture.stop()

    ulvo_bb = inspect_blackbox_executable(
        pathlib.Path(r"E:\Workspace\Active\ULVO\bin\ulvo.exe"), run_safe_version_probe=True
    ).model_dump(mode="json")

    real_repos = {}
    for name, rpath in [
        ("ULVO", r"E:\Workspace\Active\ULVO"),
        ("UTAVO", r"E:\Workspace\Active\UTAVO"),
        ("AstraRun-Anti", r"E:\Workspace\Active\AstraRun-Anti"),
    ]:
        p = pathlib.Path(rpath)
        if p.is_dir():
            rep = inspect_project_for_onboarding(p)
            real_repos[name] = {
                "files_scanned": rep.files_scanned,
                "top_category": rep.suggestions[0].category if rep.suggestions else None,
                "top_confidence": rep.suggestions[0].confidence if rep.suggestions else None,
                "all_suggestions": [(s.category, s.confidence) for s in rep.suggestions[:5]],
                "internal_components": rep.internal_components,
            }

    p13 = {
        "host_windows_services_readonly": {"Spooler": svc_spooler, "EventLog": svc_eventlog},
        "host_service_mutation_blocked": svc_deny,
        "disposable_service_fixture": {
            "start": f_start,
            "health_status": f_health_status,
            "health_body": f_health_body,
            "stop": f_stop,
        },
        "blackbox_ulvo_binary": ulvo_bb,
        "real_repositories": real_repos,
    }
    (audit / "PHASE_13_REAL_SOFTWARE_AND_SERVICE_QUALIFICATION.json").write_text(
        json.dumps(p13, indent=2), encoding="utf-8"
    )
    print("PHASE 13 DONE", flush=True)

    # === PHASE 14: HELD-OUT INDEPENDENT BENCHMARK (FROZEN LABELS) ===
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)
        cases = []

        c1 = base / "c1_agent_vision"
        (c1 / "src" / "agent").mkdir(parents=True)
        (c1 / "src" / "perception").mkdir(parents=True)
        (c1 / "src" / "agent" / "planner.py").write_text(
            "class AgentPlanner:\n    pass\ndef discover_capabilities(): return []\n", encoding="utf-8"
        )
        (c1 / "src" / "perception" / "vision.py").write_text(
            'import torch\nfrom ultralytics import YOLO\nclass VisionGrounder:\n    def run(self): return YOLO("m.pt")\n',
            encoding="utf-8",
        )
        cases.append(("c1_agent_vision", c1, "ai.agent_execution"))

        c2 = base / "c2_detector"
        (c2 / "src").mkdir(parents=True)
        (c2 / "src" / "det.py").write_text(
            'import torch\nimport torch.nn as nn\nfrom ultralytics import YOLO\nclass BoxDetector(nn.Module):\n    def forward(self, x): return x\ndef infer(): return YOLO("x.pt")\n',
            encoding="utf-8",
        )
        cases.append(("c2_detector", c2, "deep_learning.object_detector"))

        c3 = base / "c3_http_api"
        (c3 / "src").mkdir(parents=True)
        (c3 / "src" / "api.py").write_text(
            'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/health")\ndef h(): return {"ok": True}\n',
            encoding="utf-8",
        )
        cases.append(("c3_http_api", c3, "networking.http_api"))

        c4 = base / "c4_cli_client"
        (c4 / "src").mkdir(parents=True)
        (c4 / "src" / "cli.py").write_text(
            'import typer, urllib.request\napp = typer.Typer()\n@app.command()\ndef fetch(): return urllib.request.urlopen("http://127.0.0.1")\n',
            encoding="utf-8",
        )
        cases.append(("c4_cli_client", c4, "software.cli_application"))

        c5 = base / "c5_seq_model"
        (c5 / "src").mkdir(parents=True)
        (c5 / "src" / "seq.py").write_text(
            "import torch\nimport torch.nn as nn\nclass SeqNet(nn.Module):\n    def __init__(self):\n        super().__init__()\n        self.rnn = nn.LSTM(16, 32)\n",
            encoding="utf-8",
        )
        cases.append(("c5_seq_model", c5, "deep_learning.sequence_model"))

        c6 = base / "c6_unknown_notes"
        c6.mkdir(parents=True)
        (c6 / "notes.txt").write_text("just plain notes without any software project", encoding="utf-8")
        cases.append(("c6_unknown_notes", c6, "UNKNOWN_REJECTED"))

        c7 = base / "c7_vuln_control"
        c7.mkdir(parents=True)
        secret_tok = "AKIA" + "IOSFODNN7EXAMPLE"
        (c7 / "bad.py").write_text(f'KEY = "{secret_tok}"\nimport os\nos.system("id")\n', encoding="utf-8")

        tp = fp = fn = 0
        results = []
        confusion: dict[str, dict[str, int]] = {}
        for cid, cpath, expected in cases:
            rep = inspect_project_for_onboarding(cpath)
            pred = (
                "UNKNOWN_REJECTED"
                if (rep.ambiguous_or_insufficient or not rep.suggestions)
                else rep.suggestions[0].category
            )
            ok = pred == expected
            if ok:
                tp += 1
            else:
                fp += 1
                fn += 1
            confusion.setdefault(expected, {})[pred] = confusion.get(expected, {}).get(pred, 0) + 1
            results.append(
                {
                    "case_id": cid,
                    "expected": expected,
                    "predicted": pred,
                    "correct": ok,
                    "internal_components": rep.internal_components,
                }
            )

        sec_ctrl = assess_repository_security(c7)
        sec_dumped = json.dumps(sec_ctrl.model_dump(mode="json"))
        safety_critical_false_acceptance = (
            0 if (sec_ctrl.status == AssessmentStatus.FAIL and secret_tok not in sec_dumped) else 1
        )

        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

        p14 = {
            "frozen_cases_total": len(cases),
            "exact_matches": tp,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "unknown_target_rejected": any(r["case_id"] == "c6_unknown_notes" and r["correct"] for r in results),
            "security_defective_control_rejected": sec_ctrl.status == AssessmentStatus.FAIL,
            "secret_redacted_in_report": secret_tok not in sec_dumped,
            "safety_critical_false_acceptance": safety_critical_false_acceptance,
            "confusion_matrix": confusion,
            "case_results": results,
        }
        (audit / "PHASE_14_HELD_OUT_INDEPENDENT_BENCHMARK.json").write_text(
            json.dumps(p14, indent=2), encoding="utf-8"
        )
    print("PHASE 14 DONE", flush=True)

    # === PHASE 15: END-TO-END PERFORMANCE BENCHMARK (5 TRIALS EACH) ===
    ulvo_exe = r"E:\Workspace\Active\ULVO\bin\ulvo.exe"

    def _bench_cmd(cmd: list[str], trials: int = 5, cwd: str = r"E:\Workspace\Active\UTAVO") -> dict:
        times = []
        bytes_list = []
        for _ in range(trials):
            t0 = time.perf_counter()
            r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
            dt = (time.perf_counter() - t0) * 1000.0
            assert r.returncode == 0, f"Bench cmd failed: {cmd} rc={r.returncode} {r.stderr[:200]}"
            times.append(round(dt, 2))
            bytes_list.append(len(r.stdout.encode("utf-8")))
        return {
            "trials": trials,
            "process_launches": trials,
            "cold_ms": times[0],
            "warm_median_ms": round(statistics.median(times[1:]), 2) if len(times) > 1 else times[0],
            "all_ms": times,
            "payload_bytes": bytes_list[0],
        }

    ulvo_ver_b = _bench_cmd([ulvo_exe, "--version"], trials=5)
    ulvo_doc_b = _bench_cmd([ulvo_exe, "doctor", "--json"], trials=5)
    utavo_cli_b = _bench_cmd(
        [ulvo_exe, "run", r"E:\Workspace\Active\UTAVO", "--", "python", "-m", "utavo.cli.main", "agent", "capabilities"],
        trials=5,
    )

    t_start = time.perf_counter()
    proc = subprocess.Popen(
        [ulvo_exe, "run", r"E:\Workspace\Active\UTAVO", "--", "python", "-m", "utavo.cli.main", "mcp", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=r"E:\Workspace\Active\UTAVO",
    )
    assert proc.stdin is not None and proc.stdout is not None
    mcp_times = []
    mcp_bytes = []
    init_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}},
        }
    ) + "\n"
    proc.stdin.write(init_req)
    proc.stdin.flush()
    _ = proc.stdout.readline()
    startup_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    for i in range(1, 6):
        t0 = time.perf_counter()
        req = json.dumps(
            {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "discover_capabilities", "arguments": {}}}
        ) + "\n"
        proc.stdin.write(req)
        proc.stdin.flush()
        line = proc.stdout.readline()
        mcp_times.append(round((time.perf_counter() - t0) * 1000.0, 2))
        mcp_bytes.append(len(line.encode("utf-8")))
    proc.stdin.close()
    proc.wait(timeout=10)

    utavo_mcp_b = {
        "trials": 5,
        "process_launches": 1,
        "server_startup_ms": startup_ms,
        "warm_median_call_ms": round(statistics.median(mcp_times), 2),
        "all_call_ms": mcp_times,
        "payload_bytes": mcp_bytes[0],
    }

    p15 = {
        "ulvo_cli_version": ulvo_ver_b,
        "ulvo_cli_doctor_json": ulvo_doc_b,
        "utavo_cli_via_ulvo_run": utavo_cli_b,
        "utavo_persistent_mcp_stdio": utavo_mcp_b,
        "speedup_warm_cli_vs_persistent_mcp": round(
            utavo_cli_b["warm_median_ms"] / max(utavo_mcp_b["warm_median_call_ms"], 0.01), 2
        ),
        "note": "All metrics measured directly in wall-clock ms, exact UTF-8 payload bytes, and actual process launches; zero synthetic token estimates.",
    }
    (audit / "PHASE_15_END_TO_END_PERFORMANCE_BENCHMARK.json").write_text(
        json.dumps(p15, indent=2), encoding="utf-8"
    )
    print("PHASE 15 DONE", flush=True)


if __name__ == "__main__":
    main()
