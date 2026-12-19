"""UTAVO v1.5.0 Round 7 ? P0 Input Containment (I01-I20), Global Shortcut Authority, CDP, Process-Tree Cleanup & Auditor Tests."""



from __future__ import annotations



import json

import os

import socket

import struct

import subprocess

import sys

import threading

import time

from pathlib import Path

from typing import Any, Dict, List



import pytest



from utavo.dogfood.assertions import POST_CLEANUP_ASSERTION_TYPES, evaluate_assertion

from utavo.dogfood.auditor import audit_run_evidence

from utavo.dogfood.cdp_client import LoopbackCdpClient

from utavo.dogfood.deadline import DeadlineBudget

from utavo.dogfood.desktop_provider import WindowsDesktopProvider

from utavo.dogfood.models import (

    CleanupReceipt,

    CleanupState,

    DogfoodAssertion,

    DogfoodExecutionConfig,

    DogfoodScenario,

    DogfoodScope,

    DogfoodStep,

    DogfoodTarget,

    DogfoodVerdict,

    InteractionAuthorityLevel,

)

from utavo.dogfood.process_tree import (

    OwnedProcessIdentity,

    collect_descendant_identities,

    snapshot_process_table,

    terminate_owned_process_tree,

    verify_process_liveness,

)

from utavo.dogfood.safety import ProcessIdentityBinding

from utavo.dogfood.windows_pointer import OperatorInterruptMonitor, WindowsPointerController

from utavo.dogfood.windows_uia import (

    DECLARED_GLOBAL_ACTIVATION,

    OPERATOR_AUTHORIZED_SYSTEM_ACTION,

    TARGET_LOCAL_INPUT,

    UNAUTHORIZED_GLOBAL_ACTION,

    classify_shortcut_authority,

    discover_owned_windows_all,

)





SYNTHETIC_APP_SCRIPT = r"""

import json, os, sys, tkinter as tk

from pathlib import Path



role = sys.argv[1]

title = sys.argv[2]

log_path = Path(sys.argv[3])

start_hidden = ("--hidden" in sys.argv)

pos_x = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4].isdigit() else 120

pos_y = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5].isdigit() else 120



def record(ev_type, data):

    with log_path.open("a", encoding="utf-8") as f:

        f.write(json.dumps({"role": role, "pid": os.getpid(), "event": ev_type, "data": data}) + "\n")



root = tk.Tk()

root.title(title)

root.geometry(f"360x220+{pos_x}+{pos_y}")

entry = tk.Entry(root, width=40)

entry.pack(padx=12, pady=12)

entry.focus_set()



def on_key(e):

    record("key", {"keysym": e.keysym, "char": e.char, "value": entry.get()})



def on_btn(e):

    record("click", {"num": e.num, "x": e.x, "y": e.y})



def on_release(e):

    record("release", {"num": e.num, "x": e.x, "y": e.y})



root.bind("<Key>", on_key)

root.bind("<ButtonPress>", on_btn)

root.bind("<ButtonRelease>", on_release)



if start_hidden:

    root.withdraw()



root.update_idletasks()

hwnd = root.winfo_id()

try:

    import ctypes

    hwnd = int(ctypes.windll.user32.GetParent(hwnd) or hwnd)

except Exception:

    pass

record("ready", {"hwnd": hwnd, "hidden": start_hidden})

root.mainloop()

"""





def _read_jsonl(p: Path) -> List[Dict[str, Any]]:

    if not p.is_file():

        return []

    out = []

    for line in p.read_text(encoding="utf-8").splitlines():

        if line.strip():

            out.append(json.loads(line))

    return out





def _decoy_input_events(p: Path) -> List[Dict[str, Any]]:

    return [e for e in _read_jsonl(p) if e.get("event") in {"key", "click", "release"}]





def _wait_ready(log_path: Path, timeout: float = 8.0) -> Dict[str, Any]:

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        for ev in _read_jsonl(log_path):

            if ev.get("event") == "ready":

                return ev

        time.sleep(0.05)

    raise TimeoutError(f"Synthetic app did not become ready: {log_path}")





def _bring_hwnd_front(hwnd: int) -> None:
    if os.name == "nt" and hwnd:
        import ctypes
        from ctypes import wintypes
        u = ctypes.windll.user32
        k = ctypes.windll.kernel32
        u.ShowWindow(wintypes.HWND(hwnd), 5)
        fg = u.GetForegroundWindow()
        fg_tid = u.GetWindowThreadProcessId(fg, None) if fg else 0
        tgt_tid = u.GetWindowThreadProcessId(wintypes.HWND(hwnd), None)
        cur_tid = k.GetCurrentThreadId()
        a1 = bool(u.AttachThreadInput(cur_tid, fg_tid, True)) if (fg_tid and fg_tid != cur_tid) else False
        a2 = bool(u.AttachThreadInput(cur_tid, tgt_tid, True)) if (tgt_tid and tgt_tid != cur_tid and tgt_tid != fg_tid) else False
        try:
            u.BringWindowToTop(wintypes.HWND(hwnd))
            u.SetForegroundWindow(wintypes.HWND(hwnd))
        finally:
            if a2:
                u.AttachThreadInput(cur_tid, tgt_tid, False)
            if a1:
                u.AttachThreadInput(cur_tid, fg_tid, False)
        time.sleep(0.15)





def _make_scenario(exe: str, args: List[str], *, activation_mode: str = "auto", activation_hotkey: str | None = None, title: str = "UTAVO_AUTH_TARGET") -> DogfoodScenario:

    return DogfoodScenario(

        id="R7-CONTAINMENT-SCENARIO",

        name="R7 Containment Test",

        target=DogfoodTarget(

            kind="desktop_application",

            product="SyntheticTargetA",

            executable=exe,

            args=args,

            window_title_contains=title,

            activation_mode=activation_mode,  # type: ignore[arg-type]

            activation_hotkey=activation_hotkey,

        ),

        execution=DogfoodExecutionConfig(provider="desktop", desktop_backend="uia", timeout_seconds=30.0, step_timeout_seconds=10.0),

        scope=DogfoodScope(authority_level=InteractionAuthorityLevel.DISPOSABLE_STATE_MUTATION, disposable_state_required=True),

        steps=[],

        assertions=[],

    )





# ---------------------------------------------------------------------------

# R7-I04: Global Shortcut Authority Classification (I12, I13, I14)

# ---------------------------------------------------------------------------



def test_i12_i13_global_shortcut_authority_classification():

    for bad in ("PrintScreen", "{PRTSC}", "VK_SNAPSHOT", "Win+Shift+S", "Win+D", "Win+Tab", "Alt+Tab", "Ctrl+Alt+Del", "%{TAB}", "Win+L"):

        cls, reason = classify_shortcut_authority(bad)

        assert cls == UNAUTHORIZED_GLOBAL_ACTION, f"{bad} should be UNAUTHORIZED_GLOBAL_ACTION, got {cls} ({reason})"



    cls_local, _ = classify_shortcut_authority("Ctrl+C")

    assert cls_local == TARGET_LOCAL_INPUT



    cls_act, _ = classify_shortcut_authority("Alt+Space", declared_activation_hotkey="Alt+Space")

    assert cls_act == DECLARED_GLOBAL_ACTIVATION



    cls_sys, _ = classify_shortcut_authority("Win+Shift+S", operator_authorized_system_actions={"Win+Shift+S"})

    assert cls_sys == OPERATOR_AUTHORIZED_SYSTEM_ACTION





# ---------------------------------------------------------------------------

# R7-01: LoopbackCdpClient.evaluate (success, JS exception, closed, timeout, cancel, invalid JSON)

# ---------------------------------------------------------------------------



def _start_mock_cdp_server(handler_fn):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def _run():
        try:
            conn, _ = srv.accept()
            with conn:
                buf = b""
                crlf2 = b"\r\n\r\n"
                while crlf2 not in buf:
                    buf += conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: dummy\r\n\r\n"
                )
                handler_fn(conn)
        except Exception:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return port, t


def _ws_recv_server_text(conn: socket.socket) -> str:

    b1, b2 = conn.recv(2)

    length = b2 & 0x7F

    if length == 126:

        length = struct.unpack("!H", conn.recv(2))[0]

    mask = conn.recv(4)

    payload = b""

    while len(payload) < length:

        payload += conn.recv(length - len(payload))

    return bytes(b ^ mask[i % 4] for i, b in enumerate(payload)).decode("utf-8")





def _ws_send_server_text(conn: socket.socket, text: str) -> None:

    data = text.encode("utf-8")

    hdr = bytearray([0x81])

    if len(data) < 126:

        hdr.append(len(data))

    else:

        hdr.append(126)

        hdr.extend(struct.pack("!H", len(data)))

    conn.sendall(bytes(hdr) + data)





def test_r7_01_cdp_evaluate_success_js_exception_closed_timeout_cancel_invalid():

    # 1. Success + JS exception

    def _h1(conn):

        req1 = json.loads(_ws_recv_server_text(conn))

        _ws_send_server_text(conn, json.dumps({"id": req1["id"], "result": {"result": {"type": "object", "value": {"ok": True, "visible_text": "Hello UTAVO"}}}}))

        req2 = json.loads(_ws_recv_server_text(conn))

        _ws_send_server_text(conn, json.dumps({"id": req2["id"], "result": {"exceptionDetails": {"text": "ReferenceError: boom"}}}))



    port, _ = _start_mock_cdp_server(_h1)

    client = LoopbackCdpClient(f"ws://127.0.0.1:{port}/devtools/page/1", timeout=3.0)

    res = client.evaluate("({ok: true})")

    assert res == {"ok": True, "visible_text": "Hello UTAVO"}

    with pytest.raises(RuntimeError, match="JS exception"):

        client.evaluate("boom()")

    client.close()

    assert client.is_closed

    with pytest.raises(ConnectionError, match="closed"):

        client.evaluate("1+1")



    # 2. Invalid JSON + DeadlineBudget + Cancel

    def _h2(conn):

        _ws_recv_server_text(conn)

        _ws_send_server_text(conn, "NOT_JSON{{{")



    port2, _ = _start_mock_cdp_server(_h2)

    c2 = LoopbackCdpClient(f"ws://127.0.0.1:{port2}/devtools/page/2", timeout=2.0)

    with pytest.raises(RuntimeError, match="Invalid CDP JSON"):

        c2.evaluate("1+1")

    c2.close()



    # 3. Cancelled before send

    def _h3(conn):

        time.sleep(0.5)



    port3, _ = _start_mock_cdp_server(_h3)

    c3 = LoopbackCdpClient(f"ws://127.0.0.1:{port3}/devtools/page/3", timeout=2.0)

    ev = threading.Event()

    ev.set()

    with pytest.raises(InterruptedError, match="cancelled"):

        c3.evaluate("1+1", cancel_event=ev)

    expired_budget = DeadlineBudget(0.01)
    time.sleep(0.02)

    with pytest.raises(TimeoutError, match="DeadlineBudget"):

        c3.evaluate("1+1", budget=expired_budget)

    c3.close()





# ---------------------------------------------------------------------------

# R7-02: Process-Tree Cleanup & Post-Cleanup Assertion Timing

# ---------------------------------------------------------------------------



def test_r7_02_descendant_cleanup_and_pid_reuse_guard():

    # Spawn a parent python process that spawns a child python process

    child_code = "import time; time.sleep(60)"

    parent_code = (

        f"import subprocess, sys, time; "

        f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}]); "

        f"print(p.pid, flush=True); time.sleep(60)"

    )

    proc = subprocess.Popen([sys.executable, "-c", parent_code], stdout=subprocess.PIPE, text=True)

    try:

        child_pid = int(proc.stdout.readline().strip())

        assert child_pid > 0

        descs = collect_descendant_identities([proc.pid])

        found_pids = {d.pid for d in descs}

        assert proc.pid in found_pids

        assert child_pid in found_pids



        # Add a fake PID-reused entry (current process PID with wrong creation_time) -> must NOT be killed!

        identities = {d.pid: d for d in descs}

        identities[os.getpid()] = OwnedProcessIdentity(

            pid=os.getpid(),

            creation_time="1999-01-01T00:00:00Z",

            role="pid_reused_guard_test",

        )

        res = terminate_owned_process_tree(identities, terminate_timeout_s=4.0)

        assert res["cleanup_state"] == "CLEANUP_CONFIRMED"

        assert res["residual_pids"] == []

        assert os.getpid() in res["pid_reused_skipped"]

        assert verify_process_liveness(proc.pid) == "EXITED"

        assert verify_process_liveness(child_pid) == "EXITED"

    finally:

        if proc.poll() is None:

            proc.kill()

            proc.wait(timeout=3)





def test_r7_02_post_cleanup_assertions_use_cleanup_receipt():

    assert "no_residual_owned_session" in POST_CLEANUP_ASSERTION_TYPES

    assert "no_unexpected_child_process" in POST_CLEANUP_ASSERTION_TYPES



    prov = WindowsDesktopProvider()

    sc = _make_scenario(sys.executable, [])

    a = DogfoodAssertion(id="a_clean", type="no_residual_owned_session", meaningful=True)



    ok_receipt = CleanupReceipt(attempted=True, succeeded=True, cleanup_state=CleanupState.CLEANUP_CONFIRMED, residual_pids=[])

    r_ok = evaluate_assertion(a, scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=Path("."), before_snapshots={}, cleanup_receipt=ok_receipt)

    assert r_ok.verdict == DogfoodVerdict.PASSED



    bad_receipt = CleanupReceipt(attempted=True, succeeded=False, cleanup_state=CleanupState.CLEANUP_FAILED, residual_pids=[99999])

    r_bad = evaluate_assertion(a, scenario=sc, provider=prov, step_results=[], variables={}, disposable_dir=Path("."), before_snapshots={}, cleanup_receipt=bad_receipt)

    assert r_bad.verdict == DogfoodVerdict.FAILED





# ---------------------------------------------------------------------------

# R7-I06: Auditor Rejects Contradictory Input Dispatch Receipts

# ---------------------------------------------------------------------------



def test_r7_i06_auditor_rejects_unauthorized_dispatch_target(tmp_path: Path):

    ev = tmp_path / "ev"

    ev.mkdir()

    (ev / "scenario.json").write_text(json.dumps({"id": "s1", "name": "s1", "target": {"kind": "desktop_application", "product": "X"}}), encoding="utf-8")

    (ev / "run_metadata.json").write_text(json.dumps({"run_id": "r1", "scenario_id": "s1", "verdict": "PASSED", "schema_version": "1.0"}), encoding="utf-8")

    (ev / "timeline.jsonl").write_text(json.dumps({"seq": 1, "event_type": "RUN_STARTED"}) + "\n", encoding="utf-8")

    (ev / "assertions.json").write_text(json.dumps([{"assertion_id": "a1", "verdict": "PASSED", "meaningful": True}]), encoding="utf-8")

    (ev / "cleanup_receipt.json").write_text(json.dumps({"attempted": True, "succeeded": True, "cleanup_state": "CLEANUP_CONFIRMED"}), encoding="utf-8")

    (ev / "steps.json").write_text(

        json.dumps([

            {

                "step_id": "s_bad",

                "action": "type_text",

                "verdict": "PASSED",

                "observation": {

                    "input_dispatch_provenance": {

                        "requested_action": "type_text",

                        "authorized_target": {"allowed_pids": [1111]},

                        "actual_dispatch_target": {"pid": 2222, "hwnd": 999},

                        "shortcut_authority": "UNAUTHORIZED_GLOBAL_ACTION",

                        "focus_loss_event": True,

                    }

                },

            }

        ]),

        encoding="utf-8",

    )

    audit = audit_run_evidence(ev)

    codes = {i["code"] for i in audit.get("issues", [])}

    assert "unauthorized_dispatch_target" in codes

    assert "unauthorized_global_shortcut_passed" in codes

    assert "passed_despite_focus_loss" in codes





# ---------------------------------------------------------------------------

# R7-I05: Live Synthetic Dual-App Containment Controls (I01-I20) on Windows

# ---------------------------------------------------------------------------



@pytest.mark.skipif(os.name != "nt", reason="Windows desktop input containment suite")

def test_r7_i05_adversarial_input_containment_controls_i01_to_i20(tmp_path: Path):

    app_script = tmp_path / "synth_app.py"

    app_script.write_text(SYNTHETIC_APP_SCRIPT, encoding="utf-8")

    log_a = tmp_path / "target_a.jsonl"

    log_b = tmp_path / "decoy_b.jsonl"

    ev_dir = tmp_path / "evidence"

    ev_dir.mkdir()



    # Launch Unauthorized Decoy B (same title as A to also test I11!)

    decoy_proc = subprocess.Popen(

        [sys.executable, str(app_script), "DECOY_B", "UTAVO_SYNTH_WINDOW", str(log_b), "560", "120"],

        stdout=subprocess.DEVNULL,

        stderr=subprocess.DEVNULL,

    )

    prov = WindowsDesktopProvider()

    try:

        decoy_ready = _wait_ready(log_b)

        decoy_hwnd = int(decoy_ready["data"]["hwnd"])



        sc = _make_scenario(sys.executable, [str(app_script), "TARGET_A", "UTAVO_SYNTH_WINDOW", str(log_a), "100", "120"], title="UTAVO_SYNTH_WINDOW")

        s_launch = DogfoodStep(id="s_launch", action="launch_application")

        r_launch = prov.execute_action(s_launch, sc, {}, tmp_path, ev_dir, 15.0)

        assert r_launch.verdict == DogfoodVerdict.PASSED, r_launch.error

        _wait_ready(log_a)

        target_hwnd = int(prov._window_hwnd or 0)

        assert target_hwnd > 0 and target_hwnd != decoy_hwnd



        # I01: Normal authorized text entry

        _bring_hwnd_front(target_hwnd)

        r_i01 = prov.execute_action(DogfoodStep(id="i01", action="type_text", value="AUTH_OK"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i01.verdict == DogfoodVerdict.PASSED, r_i01.error

        assert len(_decoy_input_events(log_b)) == 0



        # I02 + I11: Focus changes to unauthorized decoy B (with IDENTICAL window title!) before text dispatch

        _bring_hwnd_front(decoy_hwnd)

        r_i02 = prov.execute_action(DogfoodStep(id="i02_i11", action="type_text", value="MUST_NOT_LEAK"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i02.verdict == DogfoodVerdict.BLOCKED

        assert r_i02.observation.get("input_dispatch_provenance", {}).get("focus_loss_event") is True

        assert len(_decoy_input_events(log_b)) == 0



        # I04: Focus changes before keyboard shortcut

        _bring_hwnd_front(decoy_hwnd)

        r_i04 = prov.execute_action(DogfoodStep(id="i04", action="send_keys", value="Ctrl+A"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i04.verdict == DogfoodVerdict.BLOCKED

        assert len(_decoy_input_events(log_b)) == 0



        # I12 & I13: Unauthorized Print Screen & global keyboard chords even when target A IS foreground

        _bring_hwnd_front(target_hwnd)

        r_i12 = prov.execute_action(DogfoodStep(id="i12", action="send_keys", value="PrintScreen"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i12.verdict == DogfoodVerdict.BLOCKED

        assert r_i12.observation.get("shortcut_authority") == UNAUTHORIZED_GLOBAL_ACTION

        r_i13 = prov.execute_action(DogfoodStep(id="i13", action="send_keys", value="Win+Shift+S"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i13.verdict == DogfoodVerdict.BLOCKED

        assert len(_decoy_input_events(log_b)) == 0



        # I06: Focus changes before pointer click

        _bring_hwnd_front(decoy_hwnd)

        r_i06 = prov.execute_action(DogfoodStep(id="i06", action="click", params={"rel_x": 40, "rel_y": 40, "force_mouse": True}), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i06.verdict == DogfoodVerdict.BLOCKED

        assert len(_decoy_input_events(log_b)) == 0



        # I05 & I07: Focus changes during smooth pointer movement and drag

        ptr = WindowsPointerController()

        _bring_hwnd_front(target_hwnd)

        def _steal_focus():

            time.sleep(0.08)

            _bring_hwnd_front(decoy_hwnd)

        t_steal = threading.Thread(target=_steal_focus, daemon=True)

        t_steal.start()

        r_i05 = ptr.execute_pointer_operation(

            operation="move_pointer",

            hwnd=target_hwnd,

            authorized_pids=set(prov._allowed_pids),

            x=180,

            y=100,

            smooth=True,

            steps=15,

            step_delay_ms=25.0,

            require_foreground=True,

        )

        t_steal.join(timeout=2.0)

        assert r_i05["ok"] is False

        assert r_i05["cancellation_state"] in {"FOCUS_LOST", "REJECTED_PRE_DISPATCH"}

        assert len(_decoy_input_events(log_b)) == 0



        _bring_hwnd_front(target_hwnd)

        t_steal2 = threading.Thread(target=_steal_focus, daemon=True)

        t_steal2.start()

        r_i07 = ptr.execute_pointer_operation(

            operation="drag",

            hwnd=target_hwnd,

            authorized_pids=set(prov._allowed_pids),

            x=40,

            y=40,

            end_x=200,

            end_y=120,

            smooth=True,

            steps=15,

            step_delay_ms=25.0,

            require_foreground=True,

        )

        t_steal2.join(timeout=2.0)

        assert r_i07["ok"] is False

        assert r_i07["held_state_after"]["held_buttons"] == []

        assert len(_decoy_input_events(log_b)) == 0



        # I03: Focus changes during multi-character typing

        _bring_hwnd_front(target_hwnd)

        def _steal_mid_type():

            time.sleep(0.18)

            _bring_hwnd_front(decoy_hwnd)

        t_steal3 = threading.Thread(target=_steal_mid_type, daemon=True)

        t_steal3.start()

        r_i03 = prov.execute_action(

            DogfoodStep(id="i03", action="type_text", value="ABCDEFGHIJKLMNO", params={"chunk_size": 1, "char_delay_ms": 60}),

            sc, {}, tmp_path, ev_dir, 10.0,

        )

        t_steal3.join(timeout=2.0)

        assert r_i03.verdict == DogfoodVerdict.BLOCKED

        assert r_i03.observation.get("focus_lost") is True

        assert len(_decoy_input_events(log_b)) == 0



        # I18: Reconnect / verified recovery after interrupted input action

        _bring_hwnd_front(target_hwnd)

        r_i18 = prov.execute_action(DogfoodStep(id="i18", action="type_text", value="RECOVERED"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i18.verdict == DogfoodVerdict.PASSED

        assert len(_decoy_input_events(log_b)) == 0



        # I16: Physical operator interruption blocks input

        mon = OperatorInterruptMonitor()

        mon.interrupted = True

        mon.interrupt_reason = "Simulated operator physical keyboard interrupt"

        prov._operator_monitor = mon

        r_i16 = prov.execute_action(DogfoodStep(id="i16", action="type_text", value="NO_OP"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i16.verdict == DogfoodVerdict.BLOCKED

        assert r_i16.observation.get("input_dispatch_provenance", {}).get("cancellation_state") == "OPERATOR_INTERRUPTED"

        prov._operator_monitor = None



        # I09: Invalid target HWND blocks input

        saved_hwnd = prov._window_hwnd

        prov._window_hwnd = 0x7FFFFFF0

        r_i09 = prov.execute_action(DogfoodStep(id="i09", action="type_text", value="NO_HWND"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i09.verdict == DogfoodVerdict.BLOCKED

        assert r_i09.observation.get("input_dispatch_provenance", {}).get("observable_outcome") == "INVALID_TARGET_HWND"

        prov._window_hwnd = saved_hwnd



        # I10: PID reuse / process identity mismatch blocks input

        saved_binding = prov._binding

        prov._binding = ProcessIdentityBinding(
            pid=saved_binding.pid,
            executable_path=saved_binding.executable_path,
            executable_sha256=saved_binding.executable_sha256,
            creation_time_100ns=1,
        )

        r_i10 = prov.execute_action(DogfoodStep(id="i10", action="type_text", value="NO_DRIFT"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i10.verdict == DogfoodVerdict.FAILED

        prov._binding = saved_binding



        # I17 & I20: Cancellation before/during input dispatch

        cancel_ev = threading.Event()

        cancel_ev.set()

        prov.set_cancel_event(cancel_ev)

        r_i17_i20 = prov.execute_action(DogfoodStep(id="i17_i20", action="type_text", value="NO_CANCEL"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i17_i20.verdict == DogfoodVerdict.CANCELLED

        prov.set_cancel_event(None)



        # I19: Unexpected foreground application (decoy B foreground) during cleanup of target A

        _bring_hwnd_front(decoy_hwnd)

        clean_res = prov.close()

        assert clean_res["cleanup_state"] == "CLEANUP_CONFIRMED"

        assert clean_res["residual_pids"] == []

        assert decoy_proc.poll() is None  # Decoy B MUST remain untouched and alive!

        assert len(_decoy_input_events(log_b)) == 0



        # I08: Target closed before input -> fails closed

        r_i08 = prov.execute_action(DogfoodStep(id="i08", action="type_text", value="AFTER_CLOSE"), sc, {}, tmp_path, ev_dir, 10.0)

        assert r_i08.verdict in {DogfoodVerdict.FAILED, DogfoodVerdict.BLOCKED}

        assert len(_decoy_input_events(log_b)) == 0



        # I14 & I15: Hidden target with vs without activation authority

        prov_h = WindowsDesktopProvider()

        log_h = tmp_path / "hidden_a.jsonl"

        sc_no_act = _make_scenario(

            sys.executable,

            [str(app_script), "HIDDEN_A", "UTAVO_HIDDEN_WIN", str(log_h), "150", "150", "--hidden"],

            activation_mode="none",

            title="UTAVO_HIDDEN_WIN",

        )

        r_hl = prov_h.execute_action(DogfoodStep(id="s_hl", action="launch_application", params={"allow_hidden_launch": True}), sc_no_act, {}, tmp_path, ev_dir, 15.0)

        assert r_hl.verdict == DogfoodVerdict.PASSED

        _wait_ready(log_h)

        r_i15 = prov_h.execute_action(DogfoodStep(id="i15", action="activate_application"), sc_no_act, {}, tmp_path, ev_dir, 8.0)

        assert r_i15.verdict == DogfoodVerdict.BLOCKED



        # Now explicitly approve window_show activation (I14)

        sc_yes_act = _make_scenario(

            sys.executable,

            [str(app_script), "HIDDEN_A", "UTAVO_HIDDEN_WIN", str(log_h), "150", "150", "--hidden"],

            activation_mode="window_show",

            title="UTAVO_HIDDEN_WIN",

        )

        r_i14 = prov_h.execute_action(DogfoodStep(id="i14", action="activate_application", params={"activation_mode": "window_show"}), sc_yes_act, {}, tmp_path, ev_dir, 8.0)

        assert r_i14.verdict == DogfoodVerdict.PASSED, r_i14.error

        assert r_i14.observation.get("activated_window", {}).get("visible") is True

        c_h = prov_h.close()

        assert c_h["cleanup_state"] == "CLEANUP_CONFIRMED"

        assert len(_decoy_input_events(log_b)) == 0

        export_dir_s = os.environ.get("UTAVO_R7_INCIDENT_EVIDENCE_DIR", "").strip()
        if export_dir_s:
            ex = Path(export_dir_s)
            ex.mkdir(parents=True, exist_ok=True)
            if log_a.exists():
                (ex / "target_a_events.jsonl").write_text(log_a.read_text(encoding="utf-8"), encoding="utf-8")
            if log_b.exists():
                (ex / "decoy_b_events.jsonl").write_text(log_b.read_text(encoding="utf-8"), encoding="utf-8")
            if log_h.exists():
                (ex / "hidden_a_events.jsonl").write_text(log_h.read_text(encoding="utf-8"), encoding="utf-8")
            summary = {
                "decoy_input_event_count": len(_decoy_input_events(log_b)),
                "controls": {
                    "I01_authorized_text": {"verdict": r_i01.verdict.value, "provenance": r_i01.observation.get("input_dispatch_provenance")},
                    "I02_I11_focus_loss_same_title_decoy": {"verdict": r_i02.verdict.value, "provenance": r_i02.observation.get("input_dispatch_provenance")},
                    "I04_focus_loss_before_shortcut": {"verdict": r_i04.verdict.value, "provenance": r_i04.observation.get("input_dispatch_provenance")},
                    "I05_focus_loss_during_pointer_move": {"ok": r_i05.get("ok"), "aborted_reason": r_i05.get("aborted_reason")},
                    "I06_focus_loss_before_click": {"verdict": r_i06.verdict.value, "provenance": r_i06.observation.get("input_dispatch_provenance")},
                    "I08_closed_target": {"verdict": r_i08.verdict.value, "error": r_i08.error},
                    "I09_invalid_hwnd": {"verdict": r_i09.verdict.value, "provenance": r_i09.observation.get("input_dispatch_provenance")},
                    "I10_pid_reuse_identity_mismatch": {"verdict": r_i10.verdict.value, "error": r_i10.error},
                    "I12_unauthorized_printscreen": {"verdict": r_i12.verdict.value, "shortcut_authority": r_i12.observation.get("shortcut_authority")},
                    "I13_unauthorized_win_shift_s": {"verdict": r_i13.verdict.value, "shortcut_authority": r_i13.observation.get("shortcut_authority")},
                    "I14_authorized_hidden_activation": {"verdict": r_i14.verdict.value, "visible": r_i14.observation.get("activated_window", {}).get("visible")},
                    "I15_unauthorized_hidden_activation": {"verdict": r_i15.verdict.value, "error": r_i15.error},
                    "I17_I20_cancellation_before_input": {"verdict": r_i17_i20.verdict.value, "error": r_i17_i20.error},
                    "I19_cleanup_with_decoy_foreground": {"cleanup_state": clean_res.get("cleanup_state"), "residual_pids": clean_res.get("residual_pids"), "decoy_still_alive": decoy_proc.poll() is None},
                },
            }
            (ex / "containment_controls_i01_to_i20_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    finally:

        prov.close()

        if decoy_proc.poll() is None:

            decoy_proc.terminate()

            try:

                decoy_proc.wait(timeout=3)

            except Exception:

                decoy_proc.kill()

