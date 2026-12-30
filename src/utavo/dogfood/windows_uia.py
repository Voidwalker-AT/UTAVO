"""Windows UI Automation (.NET UIAutomationClient), Win32 target-window safety, input, and screenshot bridge."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


TARGET_LOCAL_INPUT = "TARGET_LOCAL_INPUT"
DECLARED_GLOBAL_ACTIVATION = "DECLARED_GLOBAL_ACTIVATION"
OPERATOR_AUTHORIZED_SYSTEM_ACTION = "OPERATOR_AUTHORIZED_SYSTEM_ACTION"
UNAUTHORIZED_GLOBAL_ACTION = "UNAUTHORIZED_GLOBAL_ACTION"

_FORBIDDEN_GLOBAL_TOKENS = frozenset({
    "printscreen", "prtsc", "prtscr", "prntscrn", "sysrq", "vk_snapshot", "snapshot",
    "win", "lwin", "rwin", "meta", "super", "windows", "apps", "sleep",
})

_FORBIDDEN_GLOBAL_CHORDS = frozenset({
    "alt+tab", "alt+shift+tab", "alt+esc", "alt+escape",
    "ctrl+esc", "ctrl+escape", "ctrl+alt+del", "ctrl+alt+delete",
    "ctrl+shift+esc", "ctrl+shift+escape",
    "win+d", "win+tab", "win+shift+s", "win+l", "win+r", "win+e", "win+m", "win+x", "win+space",
})

_CANONICAL_MODIFIERS = {
    "ctrl": "ctrl", "control": "ctrl",
    "alt": "alt",
    "shift": "shift",
    "win": "win", "lwin": "win", "rwin": "win", "meta": "win", "super": "win", "windows": "win",
}

_CANONICAL_KEY_ALIASES = {
    "enter": "enter", "return": "enter",
    "tab": "tab",
    "esc": "esc", "escape": "esc",
    "space": "space",
    "backspace": "backspace", "bs": "backspace",
    "delete": "delete", "del": "delete",
    "insert": "insert", "ins": "insert",
    "home": "home", "end": "end",
    "pageup": "pageup", "pgup": "pageup",
    "pagedown": "pagedown", "pgdn": "pagedown",
    "up": "up", "down": "down", "left": "left", "right": "right",
    "plus": "plus", "add": "add", "minus": "minus", "subtract": "subtract",
    "=": "=", "oem_plus": "oem_plus", "oem_minus": "oem_minus", "oem_comma": "oem_comma", "oem_2": "oem_2",
    "printscreen": "printscreen", "prtsc": "printscreen", "prtscr": "printscreen",
    "prntscrn": "printscreen", "sysrq": "printscreen", "vk_snapshot": "printscreen", "snapshot": "printscreen",
    "apps": "apps", "sleep": "sleep",
}

_SENDKEYS_MAP = {
    "enter": "{ENTER}",
    "tab": "{TAB}",
    "esc": "{ESC}",
    "space": " ",
    "backspace": "{BACKSPACE}",
    "delete": "{DELETE}",
    "insert": "{INSERT}",
    "home": "{HOME}",
    "end": "{END}",
    "pageup": "{PGUP}",
    "pagedown": "{PGDN}",
    "up": "{UP}",
    "down": "{DOWN}",
    "left": "{LEFT}",
    "right": "{RIGHT}",
    "plus": "{+}",
    "add": "{ADD}",
    "minus": "-",
    "subtract": "{SUBTRACT}",
    "=": "=",
    "oem_plus": "=",
    "oem_minus": "-",
    "oem_comma": ",",
    "oem_2": "/",
}


def parse_canonical_chord(chord: str) -> tuple[tuple[str, ...], str, str]:
    """Strictly parse a human-readable key chord into (sorted_mods, canonical_key, raw_key).

    Rejects raw/unparsed SendKeys syntax (e.g. '%{TAB 1}', '{PRTSC 1}', '^{ESC}', '^+{ESC}')
    so equivalent expressions cannot bypass authority classification.
    """
    raw = (chord or "").strip()
    if not raw:
        raise ValueError("Empty key chord")
    # Reject any raw SendKeys brace/grouping/prefix syntax
    if any(ch in raw for ch in ("{", "}", "^", "%", "~", "(", ")")):
        raise ValueError(f"Raw or ambiguous SendKeys syntax rejected: {chord!r}. Use canonical Mod+Key syntax (e.g. 'Ctrl+A', 'Enter').")

    parts = [p.strip() for p in raw.split("+")]
    if any(not p for p in parts):
        raise ValueError(f"Malformed key chord with empty segment: {chord!r}")

    mod_order = {"ctrl": 0, "alt": 1, "shift": 2, "win": 3}
    mods_seen: list[str] = []
    for mod in parts[:-1]:
        ml = mod.lower()
        if ml not in _CANONICAL_MODIFIERS:
            raise ValueError(f"Unsupported modifier {mod!r} in chord {chord!r}")
        mods_seen.append(_CANONICAL_MODIFIERS[ml])
    sorted_mods = tuple(sorted(set(mods_seen), key=lambda x: mod_order[x]))

    raw_key = parts[-1]
    kl = raw_key.lower()
    if kl in _CANONICAL_KEY_ALIASES:
        canon_key = _CANONICAL_KEY_ALIASES[kl]
    elif kl in _CANONICAL_MODIFIERS:
        canon_key = _CANONICAL_MODIFIERS[kl]
    elif re.fullmatch(r"f([1-9]|1[0-2])", kl):
        canon_key = kl
    elif len(raw_key) == 1 and (raw_key.isalnum() or raw_key in "=-,./;[]\'`"):
        canon_key = raw_key.lower()
    else:
        raise ValueError(f"Unsupported key token {raw_key!r} in chord {chord!r}")

    return sorted_mods, canon_key, raw_key


def _normalize_chord_key(chord: str) -> str:
    try:
        mods, canon_key, _ = parse_canonical_chord(chord)
    except ValueError:
        return ""
    return "+".join(list(mods) + [canon_key])


def classify_shortcut_authority(
    chord: str,
    *,
    declared_activation_hotkey: Optional[str] = None,
    operator_authorized_system_actions: Optional[set[str]] = None,
) -> tuple[str, str]:
    """Classify a keyboard shortcut into TARGET_LOCAL_INPUT, DECLARED_GLOBAL_ACTIVATION,
    OPERATOR_AUTHORIZED_SYSTEM_ACTION, or UNAUTHORIZED_GLOBAL_ACTION.

    Enforces strict canonical parsing before classification and ensures scenario-declared
    activation hotkeys can NEVER grant system/OS shortcut authority (e.g. PrintScreen, Alt+Tab, Win+Shift+S).
    """
    try:
        mods, canon_key, _ = parse_canonical_chord(chord)
    except ValueError as exc:
        return UNAUTHORIZED_GLOBAL_ACTION, str(exc)

    norm = "+".join(list(mods) + [canon_key])

    # 1. Explicit operator-authorized system actions (from operator approval boundary only)
    auth_sys = set()
    for x in (operator_authorized_system_actions or set()):
        nx = _normalize_chord_key(x)
        if nx:
            auth_sys.add(nx)
    if norm in auth_sys:
        return OPERATOR_AUTHORIZED_SYSTEM_ACTION, f"Explicitly operator-authorized system action '{norm}'"

    # 2. Forbidden OS/system tokens & chords ALWAYS beat declared_activation_hotkey
    tokens = list(mods) + [canon_key]
    if any(t in _FORBIDDEN_GLOBAL_TOKENS for t in tokens):
        return UNAUTHORIZED_GLOBAL_ACTION, f"Unauthorized global/system key in shortcut '{norm}'"
    if norm in _FORBIDDEN_GLOBAL_CHORDS:
        return UNAUTHORIZED_GLOBAL_ACTION, f"Unauthorized global/OS shortcut '{norm}'"

    # 3. Non-system declared activation hotkey (e.g. Ctrl+Alt+Space)
    if declared_activation_hotkey:
        decl_norm = _normalize_chord_key(declared_activation_hotkey)
        if decl_norm and norm == decl_norm:
            return DECLARED_GLOBAL_ACTIVATION, f"Matches declared activation_hotkey '{declared_activation_hotkey}'"

    return TARGET_LOCAL_INPUT, "Target-local keyboard input"


def translate_chord_to_sendkeys(chord: str) -> str:
    """Translate strictly validated canonical key chord to WinForms SendKeys syntax."""
    mods_tuple, canon_key, raw_key = parse_canonical_chord(chord)
    if "win" in mods_tuple or canon_key in _FORBIDDEN_GLOBAL_TOKENS:
        raise ValueError(f"System/OS key chord cannot be translated via SendKeys: {chord!r}")
    mod_prefix = {"ctrl": "^", "alt": "%", "shift": "+"}
    mods = "".join(mod_prefix[m] for m in mods_tuple)
    if canon_key in _SENDKEYS_MAP:
        body = _SENDKEYS_MAP[canon_key]
    elif re.fullmatch(r"f([1-9]|1[0-2])", canon_key):
        body = "{" + canon_key.upper() + "}"
    elif len(raw_key) == 1:
        ch = raw_key.lower() if mods else raw_key
        body = ("{" + ch + "}") if ch in "+^%~(){}[]" else ch
    else:
        raise ValueError(f"Unsupported key token {raw_key!r} in chord {chord!r}")
    return f"{mods}{body}"


def probe_windows_uia() -> Dict[str, Any]:
    """Check whether Windows UI Automation (.NET UIAutomationClient) and interactive desktop are available."""
    if os.name != "nt":
        return {"available": False, "interactive_desktop": False, "reason": "Non-Windows platform"}
    ps = r"""
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type -AssemblyName System.Drawing
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $ok = ($null -ne $root)
    @{ available = $ok; interactive_desktop = [Environment]::UserInteractive; root_name = $root.Current.Name } | ConvertTo-Json -Compress
} catch {
    @{ available = $false; interactive_desktop = [Environment]::UserInteractive; reason = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW,
        )
        if r.returncode == 0 and r.stdout.strip():
            return json.loads(r.stdout.strip().splitlines()[-1])
        return {"available": False, "interactive_desktop": False, "reason": r.stderr.strip() or "UIA probe failed"}
    except Exception as exc:
        return {"available": False, "interactive_desktop": False, "reason": str(exc)}


def _run_uia_ps(payload: Dict[str, Any], timeout: float = 15.0) -> Dict[str, Any]:
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    ps = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class UtavoWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern void SwitchToThisWindow(IntPtr hWnd, bool fAltTab);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags);
    [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetDesktopWindow();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder lpClassName, int nMaxCount);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT Point);
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
    public static System.Collections.Generic.List<long> EnumVisibleWindowsForPids(int[] pids) {
        var allowed = new System.Collections.Generic.HashSet<int>(pids);
        var result = new System.Collections.Generic.List<long>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
            if (!IsWindow(hWnd) || !IsWindowVisible(hWnd)) return true;
            uint wPid = 0;
            GetWindowThreadProcessId(hWnd, out wPid);
            if (allowed.Count > 0 && !allowed.Contains((int)wPid)) return true;
            RECT r;
            if (!GetWindowRect(hWnd, out r)) return true;
            if ((r.Right - r.Left) <= 0 || (r.Bottom - r.Top) <= 0) return true;
            result.Add(hWnd.ToInt64());
            return true;
        }, IntPtr.Zero);
        return result;
    }
}
"@
try { [UtavoWin32]::SetProcessDpiAwarenessContext([IntPtr](-4)) | Out-Null } catch {}

$req = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("__PAYLOAD__")) | ConvertFrom-Json
$AE = [System.Windows.Automation.AutomationElement]
$PC = [System.Windows.Automation.PropertyCondition]
$TW = [System.Windows.Automation.TreeScope]
$root = $AE::RootElement

$allowedPids = New-Object 'System.Collections.Generic.HashSet[int]'
$targetPid = [int]$req.pid
if ($targetPid -gt 0) { [void]$allowedPids.Add($targetPid) }
if ($req.allowed_pids) {
    foreach ($ap in $req.allowed_pids) { [void]$allowedPids.Add([int]$ap) }
}

function Get-ChildPids($parentPid) {
    if ($parentPid -le 0) { return @() }
    try {
        return @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$parentPid" -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.ProcessId })
    } catch { return @() }
}

function Get-WindowRectDict($hwndVal) {
    $r = New-Object UtavoWin32+RECT
    if ($hwndVal -le 0) { return $null }
    if (-not [UtavoWin32]::GetWindowRect([IntPtr]$hwndVal, [ref]$r)) { return $null }
    return @{ left = [int]$r.Left; top = [int]$r.Top; right = [int]$r.Right; bottom = [int]$r.Bottom; width = [int]($r.Right - $r.Left); height = [int]($r.Bottom - $r.Top) }
}

function Get-TargetWindows($tPid, $titleContains) {
    $wins = @()
    $cond = if ($tPid -gt 0) { New-Object $PC($AE::ProcessIdProperty, [int]$tPid) } else { [System.Windows.Automation.Condition]::TrueCondition }
    $found = $root.FindAll($TW::Children, $cond)
    foreach ($el in $found) {
        try {
            $name = [string]$el.Current.Name
            if ($titleContains -and ($name -notlike "*$titleContains*")) { continue }
            $wins += $el
        } catch {}
    }
    if ($wins.Count -eq 0 -and $tPid -gt 0) {
        try {
            $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
            $byParent = @{}
            foreach ($pr in $allProcs) {
                $ppid = [int]$pr.ParentProcessId
                if (-not $byParent.ContainsKey($ppid)) { $byParent[$ppid] = @() }
                $byParent[$ppid] += [int]$pr.ProcessId
            }
            $queue = New-Object System.Collections.Generic.Queue[int]
            $visited = New-Object System.Collections.Generic.HashSet[int]
            [void]$visited.Add([int]$tPid)
            $queue.Enqueue([int]$tPid)
            $descendants = @()
            while ($queue.Count -gt 0 -and $descendants.Count -lt 64) {
                $cur = $queue.Dequeue()
                if ($byParent.ContainsKey($cur)) {
                    foreach ($cid in $byParent[$cur]) {
                        if ($visited.Add($cid)) {
                            $descendants += $cid
                            $queue.Enqueue($cid)
                        }
                    }
                }
            }
            foreach ($dpid in $descendants) {
                $cCond = New-Object $PC($AE::ProcessIdProperty, [int]$dpid)
                $cFound = $root.FindAll($TW::Children, $cCond)
                foreach ($el in $cFound) {
                    try {
                        $name = [string]$el.Current.Name
                        if ($titleContains -and ($name -notlike "*$titleContains*")) { continue }
                        $wins += $el
                    } catch {}
                }
            }
        } catch {}
    }
    return $wins
}

function Resolve-ControlType($c) {
    $ct = ($c.ControlType.ProgrammaticName -replace '^ControlType\.', '')
    if ($ct -eq 'Pane' -and $c.ClassName) {
        $cn = ([string]$c.ClassName).ToUpperInvariant()
        if ($cn -match 'BUTTON') { return 'Button' }
        if ($cn -match 'EDIT') { return 'Edit' }
        if ($cn -match 'COMBOBOX') { return 'ComboBox' }
        if ($cn -match 'STATIC') { return 'Text' }
    }
    return $ct
}

function Match-Control($el, $sel) {
    $c = $el.Current
    $ct = Resolve-ControlType $c
    if ($sel.role) {
        $r = $sel.role.ToLower()
        $map = @{ 'button'='Button'; 'textbox'='Edit'; 'input'='Edit'; 'edit'='Edit'; 'combobox'='ComboBox'; 'dropdown'='ComboBox'; 'checkbox'='CheckBox'; 'label'='Text'; 'text'='Text'; 'tab'='TabItem'; 'listitem'='ListItem'; 'menuitem'='MenuItem'; 'window'='Window'; 'pane'='Pane'; 'custom'='Custom' }
        $want = if ($map.ContainsKey($r)) { $map[$r] } else { $sel.role }
        if ($ct.ToLower() -ne $want.ToLower()) { return $false }
    }
    if ($sel.control_type -and ($ct.ToLower() -ne $sel.control_type.ToLower())) { return $false }
    if ($sel.class_name -and ([string]$c.ClassName -ne [string]$sel.class_name)) { return $false }
    if ($sel.automation_id -and ([string]$c.AutomationId -ne [string]$sel.automation_id)) { return $false }
    if ($sel.name -and ([string]$c.Name -ne [string]$sel.name)) { return $false }
    if ($sel.text -and ([string]$c.Name -notlike "*$($sel.text)*")) { return $false }
    return $true
}

function Find-MatchingControls($win, $sel) {
    $all = $win.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $out = @()
    foreach ($el in $all) {
        try { if (Match-Control $el $sel) { $out += $el } } catch {}
    }
    return $out
}

function Describe-Element($el, $winRect) {
    $c = $el.Current
    $val = $null
    try {
        $vp = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) { $val = $vp.Current.Value }
    } catch {}
    $selVal = $null
    try {
        $sp = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern, [ref]$sp)) {
            $items = $sp.Current.GetSelection()
            if ($items.Length -gt 0) { $selVal = $items[0].Current.Name }
        }
    } catch {}
    $resolvedCt = Resolve-ControlType $c
    if ($null -eq $val -and $resolvedCt -eq 'Edit' -and [int64]$c.NativeWindowHandle -gt 0) {
        try {
            $sb = New-Object System.Text.StringBuilder 4096
            [UtavoWin32]::GetWindowText([IntPtr]([int64]$c.NativeWindowHandle), $sb, $sb.Capacity) | Out-Null
            $val = $sb.ToString()
        } catch {}
    }
    $bounds = $null
    $relBounds = $null
    try {
        $br = $c.BoundingRectangle
        if (-not [double]::IsInfinity($br.Width) -and -not [double]::IsInfinity($br.Height) -and $br.Width -gt 0 -and $br.Height -gt 0) {
            $bl = [int][Math]::Round($br.Left); $bt = [int][Math]::Round($br.Top)
            $bw = [int][Math]::Round($br.Width); $bh = [int][Math]::Round($br.Height)
            $bounds = @{ left = $bl; top = $bt; right = ($bl + $bw); bottom = ($bt + $bh); width = $bw; height = $bh }
            if ($null -ne $winRect) { $relBounds = @{ x = ($bl - $winRect.left); y = ($bt - $winRect.top); width = $bw; height = $bh } }
        }
    } catch {}
    return @{
        name = [string]$c.Name; automation_id = [string]$c.AutomationId; control_type = $resolvedCt
        class_name = [string]$c.ClassName; is_enabled = [bool]$c.IsEnabled; is_offscreen = [bool]$c.IsOffscreen
        has_keyboard_focus = [bool]$c.HasKeyboardFocus; value = $val; selected = $selVal
        hwnd = [int64]$c.NativeWindowHandle; bounds = $bounds; rel_bounds = $relBounds
    }
}

function Test-TargetWindow($hwndVal, $expectedPid) {
    if ($hwndVal -le 0) { return @{ ok = $false; error = "Invalid window handle ($hwndVal)" } }
    $ptr = [IntPtr]$hwndVal
    if (-not [UtavoWin32]::IsWindow($ptr)) { return @{ ok = $false; error = "Stale or closed window handle ($hwndVal)" } }
    [uint32]$wPid = 0
    [UtavoWin32]::GetWindowThreadProcessId($ptr, [ref]$wPid) | Out-Null
    if ($expectedPid -gt 0 -and (-not $allowedPids.Contains([int]$wPid))) {
        return @{ ok = $false; error = "Window handle ($hwndVal) belongs to pid=$wPid, expected pid=$expectedPid" }
    }
    return @{ ok = $true; owner_pid = [int]$wPid }
}

function Assert-TargetForeground($hwndVal, $expectedPid, $allowActivate) {
    $chk = Test-TargetWindow $hwndVal $expectedPid
    if (-not $chk.ok) { return @{ ok = $false; focus_blocked = $true; error = $chk.error } }
    $ptr = [IntPtr]$hwndVal
    if ([UtavoWin32]::IsIconic($ptr)) { return @{ ok = $false; focus_blocked = $true; error = 'Target window is minimized; refusing input' } }
    if (-not [UtavoWin32]::IsWindowVisible($ptr)) { return @{ ok = $false; focus_blocked = $true; error = 'Target window is not visible; refusing input' } }
    if ($allowActivate) {
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            [UtavoWin32]::SetForegroundWindow($ptr) | Out-Null
            Start-Sleep -Milliseconds 60
            $fgChk = [UtavoWin32]::GetForegroundWindow()
            [uint32]$fgChkPid = 0
            if ($fgChk -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fgChk, [ref]$fgChkPid) | Out-Null }
            if ($expectedPid -le 0 -or $allowedPids.Contains([int]$fgChkPid)) { break }
            [uint32]$fgTid = if ($fgChk -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fgChk, [ref]$fgChkPid) } else { [uint32]0 }
            [uint32]$tgtPidTmp = 0
            $tgtTid = [UtavoWin32]::GetWindowThreadProcessId($ptr, [ref]$tgtPidTmp)
            $curTid = [UtavoWin32]::GetCurrentThreadId()
            # Fail-closed: never inject global keybd_event(VK_MENU) during focus verification
            $attFg = $false
            $attTgt = $false
            try {
                if ($fgTid -ne 0 -and $fgTid -ne $curTid) { $attFg = [UtavoWin32]::AttachThreadInput($curTid, $fgTid, $true) }
                if ($tgtTid -ne 0 -and $tgtTid -ne $curTid -and $tgtTid -ne $fgTid) { $attTgt = [UtavoWin32]::AttachThreadInput($curTid, $tgtTid, $true) }
                [UtavoWin32]::ShowWindow($ptr, 5) | Out-Null
                [UtavoWin32]::SwitchToThisWindow($ptr, $true)
                [UtavoWin32]::BringWindowToTop($ptr) | Out-Null
                [UtavoWin32]::SetForegroundWindow($ptr) | Out-Null
            } finally {
                if ($attTgt) { [UtavoWin32]::AttachThreadInput($curTid, $tgtTid, $false) | Out-Null }
                if ($attFg) { [UtavoWin32]::AttachThreadInput($curTid, $fgTid, $false) | Out-Null }
            }
            Start-Sleep -Milliseconds 80
            $fgChk2 = [UtavoWin32]::GetForegroundWindow()
            [uint32]$fgChkPid2 = 0
            if ($fgChk2 -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fgChk2, [ref]$fgChkPid2) | Out-Null }
            if ($allowedPids.Contains([int]$fgChkPid2)) { break }
        }
    }
    $fg = [UtavoWin32]::GetForegroundWindow()
    [uint32]$fgPid = 0
    if ($fg -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fg, [ref]$fgPid) | Out-Null }
    $fgHwndInt = [int64]$fg
    if ($expectedPid -gt 0 -and (-not $allowedPids.Contains([int]$fgPid))) {
        return @{ ok = $false; focus_blocked = $true; focus_lost = $true; foreground_hwnd = $fgHwndInt; foreground_pid = [int]$fgPid; error = "Focus safety violation: foreground belongs to pid=$fgPid (hwnd=$fgHwndInt), expected pid=$expectedPid" }
    }
    return @{ ok = $true; foreground_hwnd = $fgHwndInt; foreground_pid = [int]$fgPid }
}

$op = $req.op
$titleContains = $req.window_title_contains
$wins = @(Get-TargetWindows $targetPid $titleContains)

if ($op -eq 'clipboard_read') {
    $txt = ""
    if ([System.Windows.Forms.Clipboard]::ContainsText()) { $txt = [System.Windows.Forms.Clipboard]::GetText() }
    if ($txt.Length -gt 8192) { $txt = $txt.Substring(0, 8192) }
    @{ ok = $true; text = $txt; length = $txt.Length } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'clipboard_write') {
    $txt = [string]$req.value
    [System.Windows.Forms.Clipboard]::SetText($txt)
    @{ ok = $true; length = $txt.Length } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'discover_windows') {
    $fg = [UtavoWin32]::GetForegroundWindow()
    $res = @()
    $seenDisc = New-Object 'System.Collections.Generic.HashSet[int64]'
    foreach ($w in $wins) {
        $hw = [int64]$w.Current.NativeWindowHandle
        [void]$seenDisc.Add($hw)
        $res += @{
            pid = [int]$w.Current.ProcessId; hwnd = $hw; title = [string]$w.Current.Name
            control_type = ($w.Current.ControlType.ProgrammaticName -replace '^ControlType\.', '')
            bounds = (Get-WindowRectDict $hw)
            is_minimized = [bool]([UtavoWin32]::IsIconic([IntPtr]$hw))
            is_foreground = ($hw -eq [int64]$fg)
            discovery_mechanism = 'uia'
            uia_available = $true
        }
    }
    try {
        $pidList = New-Object 'System.Collections.Generic.List[int]'
        foreach ($ap in $allowedPids) { if ($ap -gt 0) { [void]$pidList.Add([int]$ap) } }
        if ($targetPid -gt 0 -and -not $pidList.Contains([int]$targetPid)) { [void]$pidList.Add([int]$targetPid) }
        if ($pidList.Count -gt 0) {
            $enumHwnds = [UtavoWin32]::EnumVisibleWindowsForPids($pidList.ToArray())
            foreach ($ehw in $enumHwnds) {
                if ($ehw -le 0 -or -not $seenDisc.Add([int64]$ehw)) { continue }
                $sb = New-Object System.Text.StringBuilder 512
                [void][UtavoWin32]::GetWindowText([IntPtr]$ehw, $sb, $sb.Capacity)
                $wtTitle = $sb.ToString()
                if ($titleContains -and ($wtTitle -notlike "*$titleContains*")) { continue }
                $csb = New-Object System.Text.StringBuilder 256
                [void][UtavoWin32]::GetClassName([IntPtr]$ehw, $csb, $csb.Capacity)
                [uint32]$ewPid = 0
                [void][UtavoWin32]::GetWindowThreadProcessId([IntPtr]$ehw, [ref]$ewPid)
                $res += @{
                    pid = [int]$ewPid; hwnd = [int64]$ehw; title = $wtTitle
                    class_name = $csb.ToString()
                    control_type = 'Window'
                    bounds = (Get-WindowRectDict $ehw)
                    is_minimized = [bool]([UtavoWin32]::IsIconic([IntPtr]$ehw))
                    is_foreground = ([int64]$ehw -eq [int64]$fg)
                    discovery_mechanism = 'win32_enum_windows'
                    uia_available = $false
                }
            }
        }
    } catch {}
    @{ ok = $true; windows = $res } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

if ($op -eq 'detect_error_dialogs') {
    $dialogs = @()
    $seenHwnds = New-Object 'System.Collections.Generic.HashSet[int64]'
    $scanWins = @($wins)
    try {
        foreach ($ap in $allowedPids) {
            if ($ap -le 0) { continue }
            $pCond = New-Object $PC($AE::ProcessIdProperty, [int]$ap)
            $pFound = $root.FindAll($TW::Children, $pCond)
            foreach ($el in $pFound) { $scanWins += $el }
        }
    } catch {}
    foreach ($w in $scanWins) {
        try {
            $dh = [int64]$w.Current.NativeWindowHandle
            if ($dh -le 0 -or -not $seenHwnds.Add($dh)) { continue }
            $t = [string]$w.Current.Name
            $clsSb = New-Object System.Text.StringBuilder 256
            [void][UtavoWin32]::GetClassName([IntPtr]$dh, $clsSb, $clsSb.Capacity)
            $clsName = $clsSb.ToString()
            $dpid = [uint32]0
            [void][UtavoWin32]::GetWindowThreadProcessId([IntPtr]$dh, [ref]$dpid)
            $isDialogClass = ($clsName -eq '#32770')
            $isErrTitle = ($t -match 'Error|Exception|Fatal|Warning|Crash|Failed to execute|Unhandled|Stopped working')
            if ($isDialogClass -or $isErrTitle) {
                $bodyTexts = @()
                try {
                    $desc = $w.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
                    foreach ($de in $desc) {
                        $dn = [string]$de.Current.Name
                        if ($dn -and $dn -ne $t -and $bodyTexts.Count -lt 12) { $bodyTexts += $dn }
                    }
                } catch {}
                $bodyJoined = ($bodyTexts -join ' | ')
                if ($isErrTitle -or ($isDialogClass -and ($bodyJoined -match 'Error|Exception|Fatal|Traceback|Failed to execute|Errno|Crash' -or $bodyTexts.Count -gt 0))) {
                    $dialogs += @{ hwnd = $dh; pid = [int]$dpid; class_name = $clsName; title = $t; dialog_text = $bodyJoined }
                }
            }
        } catch {}
    }
    @{ ok = $true; error_dialogs = $dialogs } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

$win = $null
$winHwnd = [int64]0
$winTitle = ''
if ($req.hwnd -and [int64]$req.hwnd -gt 0) {
    $chk = Test-TargetWindow ([int64]$req.hwnd) $targetPid
    if (-not $chk.ok) { @{ ok = $false; stale_window = $true; error = $chk.error } | ConvertTo-Json -Compress; exit 0 }
    $winHwnd = [int64]$req.hwnd
    $tsb = New-Object System.Text.StringBuilder 512
    [void][UtavoWin32]::GetWindowText([IntPtr]$winHwnd, $tsb, $tsb.Capacity)
    $winTitle = $tsb.ToString()
    try { $win = $AE::FromHandle([IntPtr]$winHwnd) } catch {}
}
if ($null -eq $win -and $winHwnd -le 0) {
    if ($wins.Count -eq 0) { @{ ok = $false; error = "No matching window found for pid=$targetPid" } | ConvertTo-Json -Compress; exit 0 }
    $win = $wins[0]
}
if ($null -ne $win) {
    if ($winHwnd -le 0) { $winHwnd = [int64]$win.Current.NativeWindowHandle }
    if (-not $winTitle) { try { $winTitle = [string]$win.Current.Name } catch {} }
}
$winRect = Get-WindowRectDict $winHwnd

if ($op -eq 'inspect_window') {
    $fg = [UtavoWin32]::GetForegroundWindow()
    $dpi = 96
    try { $dpi = [int][UtavoWin32]::GetDpiForWindow([IntPtr]$winHwnd) } catch {}
    $all = $win.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $modals = @()
    foreach ($w in $wins) {
        if ([int64]$w.Current.NativeWindowHandle -ne $winHwnd) {
            $modals += @{ hwnd = [int64]$w.Current.NativeWindowHandle; title = [string]$w.Current.Name }
        }
    }
    @{
        ok = $true; hwnd = $winHwnd; pid = [int]$win.Current.ProcessId; title = $winTitle
        bounds = $winRect; dpi = $dpi
        is_minimized = [bool]([UtavoWin32]::IsIconic([IntPtr]$winHwnd))
        is_visible = [bool]([UtavoWin32]::IsWindowVisible([IntPtr]$winHwnd))
        is_foreground = ($winHwnd -eq [int64]$fg)
        controls_count = [int]$all.Count
        secondary_windows = $modals
        child_pids = @(Get-ChildPids $targetPid)
    } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

if ($op -eq 'focus') {
    if ([bool]$req.restore_if_minimized -and [UtavoWin32]::IsIconic([IntPtr]$winHwnd)) {
        [UtavoWin32]::ShowWindow([IntPtr]$winHwnd, 9) | Out-Null
        Start-Sleep -Milliseconds 100
    }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid $true
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    if ($req.selector) {
        $matches = @(Find-MatchingControls $win $req.selector)
        if ($matches.Count -gt 0) {
            $idx = if ($null -ne $req.selector.index) { [int]$req.selector.index } else { 0 }
            $el = $matches[[Math]::Min($idx, $matches.Count - 1)]
            try { $el.SetFocus() } catch {}
            Start-Sleep -Milliseconds 50
        }
    }
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; bounds = (Get-WindowRectDict $winHwnd); foreground_pid = $fgRes.foreground_pid } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'minimize_window') {
    [UtavoWin32]::ShowWindow([IntPtr]$winHwnd, 6) | Out-Null
    Start-Sleep -Milliseconds 120
    @{ ok = $true; hwnd = $winHwnd; is_minimized = [bool]([UtavoWin32]::IsIconic([IntPtr]$winHwnd)) } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'restore_window') {
    [UtavoWin32]::ShowWindow([IntPtr]$winHwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 120
    [UtavoWin32]::SetForegroundWindow([IntPtr]$winHwnd) | Out-Null
    Start-Sleep -Milliseconds 80
    @{ ok = $true; hwnd = $winHwnd; is_minimized = [bool]([UtavoWin32]::IsIconic([IntPtr]$winHwnd)); bounds = (Get-WindowRectDict $winHwnd) } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'resize_window') {
    $newW = [int]$req.width; $newH = [int]$req.height
    $r = Get-WindowRectDict $winHwnd
    if ($null -eq $r) { @{ ok = $false; error = "Cannot read window rect" } | ConvertTo-Json -Compress; exit 0 }
    $okPos = [UtavoWin32]::SetWindowPos([IntPtr]$winHwnd, [IntPtr]::Zero, $r.left, $r.top, $newW, $newH, 0x0004)
    Start-Sleep -Milliseconds 120
    @{ ok = [bool]$okPos; hwnd = $winHwnd; before_bounds = $r; bounds = (Get-WindowRectDict $winHwnd) } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'enumerate_controls') {
    $all = $win.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $controls = @(); $texts = @()
    foreach ($el in $all) {
        try {
            $d = Describe-Element $el $winRect
            $controls += $d
            if ($d.name) { $texts += $d.name }
            if ($d.value) { $texts += [string]$d.value }
        } catch {}
        if ($controls.Count -ge 250) { break }
    }
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; bounds = $winRect; controls = $controls; visible_text = ($texts -join "`n") } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

if ($op -eq 'find_control') {
    $matches = @(Find-MatchingControls $win $req.selector)
    $described = @()
    foreach ($m in $matches) {
        $described += (Describe-Element $m $winRect)
        if ($described.Count -ge 25) { break }
    }
    @{ ok = ($described.Count -gt 0); hwnd = $winHwnd; count = $described.Count; controls = $described } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

if ($op -eq 'capture_screenshot') {
    $outPath = [string]$req.output_path
    $chk = Test-TargetWindow $winHwnd $targetPid
    if (-not $chk.ok) { @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = $chk.error } | ConvertTo-Json -Compress; exit 0 }
    if ([UtavoWin32]::IsIconic([IntPtr]$winHwnd)) { @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = 'Target window is minimized; cannot capture target-window screenshot' } | ConvertTo-Json -Compress; exit 0 }
    if (-not [UtavoWin32]::IsWindowVisible([IntPtr]$winHwnd)) { @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = 'Target window is not visible' } | ConvertTo-Json -Compress; exit 0 }
    $r = Get-WindowRectDict $winHwnd
    if ($null -eq $r -or $r.width -le 1 -or $r.height -le 1) { @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = 'Invalid window dimensions' } | ConvertTo-Json -Compress; exit 0 }
    $ownerPid = [uint32]0
    [void][UtavoWin32]::GetWindowThreadProcessId([IntPtr]$winHwnd, [ref]$ownerPid)
    $cr = New-Object UtavoWin32+RECT
    $clientBounds = $null
    if ([UtavoWin32]::GetClientRect([IntPtr]$winHwnd, [ref]$cr)) {
        $clientBounds = @{ left = [int]$cr.Left; top = [int]$cr.Top; right = [int]$cr.Right; bottom = [int]$cr.Bottom; width = [int]($cr.Right - $cr.Left); height = [int]($cr.Bottom - $cr.Top) }
    }
    $dpiScale = 1.0
    try {
        $dpiVal = [UtavoWin32]::GetDpiForWindow([IntPtr]$winHwnd)
        if ($dpiVal -gt 0) { $dpiScale = [Math]::Round($dpiVal / 96.0, 4) }
    } catch {}
    $ownedHits = 0; $totalHits = 0
    foreach ($fx in @(0.2, 0.5, 0.8)) {
        foreach ($fy in @(0.2, 0.5, 0.8)) {
            $pt = New-Object UtavoWin32+POINT
            $pt.X = [int]($r.left + $r.width * $fx)
            $pt.Y = [int]($r.top + $r.height * $fy)
            $hitHwnd = [UtavoWin32]::WindowFromPoint($pt)
            $totalHits += 1
            if ($hitHwnd -ne [IntPtr]::Zero) {
                $hitPid = [uint32]0
                [void][UtavoWin32]::GetWindowThreadProcessId($hitHwnd, [ref]$hitPid)
                if ([int64]$hitHwnd -eq $winHwnd -or $allowedPids.Contains([int]$hitPid) -or ([int]$hitPid -eq [int]$ownerPid -and $ownerPid -gt 0)) {
                    $ownedHits += 1
                }
            }
        }
    }
    $occState = if ($ownedHits -eq $totalHits) { 'unoccluded' } elseif ($ownedHits -eq 0) { 'occluded' } else { 'partially_occluded' }
    $w = $r.width; $h = $r.height
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $pwOk = [UtavoWin32]::PrintWindow([IntPtr]$winHwnd, $hdc, 2)
    $g.ReleaseHdc($hdc); $g.Dispose()
    if (-not $pwOk) {
        $bmp.Dispose()
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; degraded = $true; error = 'PrintWindow failed; refused silent screen-crop substitution' } | ConvertTo-Json -Compress
        exit 0
    }
    $firstPx = $bmp.GetPixel(0, 0).ToArgb(); $nonUniform = $false
    $stepX = [Math]::Max(1, [int]($w / 12)); $stepY = [Math]::Max(1, [int]($h / 12))
    for ($px = 0; $px -lt $w -and -not $nonUniform; $px += $stepX) {
        for ($py = 0; $py -lt $h; $py += $stepY) { if ($bmp.GetPixel($px, $py).ToArgb() -ne $firstPx) { $nonUniform = $true; break } }
    }
    if (-not $nonUniform) {
        $bmp.Dispose()
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; error = 'Captured screenshot is blank or uniform solid color' } | ConvertTo-Json -Compress
        exit 0
    }
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    @{ ok = $true; hwnd = $winHwnd; owner_pid = [int]$ownerPid; title = $winTitle; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; bounds = $r; client_bounds = $clientBounds; dpi_scale = $dpiScale; occlusion_state = $occState; path = $outPath } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'close_window') {
    $wp = $null
    if ($win.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern, [ref]$wp)) {
        $wp.Close()
        @{ ok = $true; hwnd = $winHwnd; closed = $true } | ConvertTo-Json -Compress
    } else { @{ ok = $false; error = 'WindowPattern not supported' } | ConvertTo-Json -Compress }
    exit 0
}

function Test-AuthorizedRoot($req, [int64]$winHwnd) {
    $hasReqRoot = ($null -ne $req.authorized_root_hwnd -and [int64]$req.authorized_root_hwnd -gt 0)
    if ($hasReqRoot -and $winHwnd -gt 0 -and [int64]$req.authorized_root_hwnd -ne $winHwnd) {
        return @{ ok = $false; focus_blocked = $true; pre_dispatch_rejected = $true; reason_code = 'UNAUTHORIZED_WINDOW_SCOPE'; error = "Pre-dispatch rejected: caller authorized_root_hwnd=$($req.authorized_root_hwnd) != target winHwnd=$winHwnd" }
    }
    $root = if ($winHwnd -gt 0) { $winHwnd } elseif ($hasReqRoot) { [int64]$req.authorized_root_hwnd } else { [int64]0 }
    return @{ ok = $true; root = $root }
}

if ($op -eq 'type_text') {
    $rootChk = Test-AuthorizedRoot $req $winHwnd
    if (-not $rootChk.ok) { $rootChk | ConvertTo-Json -Compress; exit 0 }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    if ($req.selector) {
        $matches = @(Find-MatchingControls $win $req.selector)
        if ($matches.Count -gt 0) { try { $matches[0].SetFocus() } catch {}; Start-Sleep -Milliseconds 40 }
    }
    $fgRes2 = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgRes2.ok) { $fgRes2 | ConvertTo-Json -Compress; exit 0 }
    if ($req.clear_first) {
        $fgClr = Assert-TargetForeground $winHwnd $targetPid $false
        if (-not $fgClr.ok) { $fgClr | ConvertTo-Json -Compress; exit 0 }
        [System.Windows.Forms.SendKeys]::SendWait('^a')
        Start-Sleep -Milliseconds 30
    }
    $txt = [string]$req.value
    $chunkSize = if ($req.chunk_size -and [int]$req.chunk_size -gt 0) { [int]$req.chunk_size } else { 1 }
    $charDelayMs = if ($req.char_delay_ms -and [int]$req.char_delay_ms -gt 0) { [int]$req.char_delay_ms } else { 0 }
    $dispatched = 0
    for ($idx = 0; $idx -lt $txt.Length; $idx += $chunkSize) {
        $fgChunk = Assert-TargetForeground $winHwnd $targetPid $false
        if (-not $fgChunk.ok) {
            @{ ok = $false; focus_blocked = $true; focus_lost = $true; method = 'FocusSendKeysChunked'; hwnd = $winHwnd; dispatched_chars = $dispatched; total_chars = $txt.Length; foreground_hwnd = $fgChunk.foreground_hwnd; foreground_pid = $fgChunk.foreground_pid; error = "Focus lost during multi-character typing after $dispatched/$($txt.Length) chars: $($fgChunk.error)" } | ConvertTo-Json -Compress
            exit 0
        }
        $len = [Math]::Min($chunkSize, $txt.Length - $idx)
        $part = $txt.Substring($idx, $len)
        $escPart = $part -replace '([+^%~(){}\[\]])', '{$1}'
        [System.Windows.Forms.SendKeys]::SendWait($escPart)
        $dispatched += $len
        if ($charDelayMs -gt 0 -and ($idx + $len) -lt $txt.Length) { Start-Sleep -Milliseconds $charDelayMs }
    }
    if ($req.submit) {
        Start-Sleep -Milliseconds 40
        $fgSub = Assert-TargetForeground $winHwnd $targetPid $false
        if (-not $fgSub.ok) {
            @{ ok = $false; focus_blocked = $true; focus_lost = $true; method = 'FocusSendKeysChunked'; hwnd = $winHwnd; dispatched_chars = $dispatched; total_chars = $txt.Length; foreground_hwnd = $fgSub.foreground_hwnd; foreground_pid = $fgSub.foreground_pid; error = "Focus lost before submit ENTER: $($fgSub.error)" } | ConvertTo-Json -Compress
            exit 0
        }
        [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
    }
    $fgPost = Assert-TargetForeground $winHwnd $targetPid $false
    @{ ok = $true; method = 'FocusSendKeysChunked'; hwnd = $winHwnd; typed_length = $txt.Length; dispatched_chars = $dispatched; submitted = [bool]$req.submit; foreground_hwnd = $fgRes2.foreground_hwnd; foreground_pid = $fgRes2.foreground_pid; post_dispatch_foreground_hwnd = $fgPost.foreground_hwnd; post_dispatch_foreground_pid = $fgPost.foreground_pid; focus_lost_after_dispatch = (-not $fgPost.ok) } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'send_keys') {
    $allowGlobal = [bool]$req.allow_global_activation
    $fgHwndOut = 0
    $fgPidOut = 0
    if (-not $allowGlobal) {
        $rootChk = Test-AuthorizedRoot $req $winHwnd
        if (-not $rootChk.ok) { $rootChk | ConvertTo-Json -Compress; exit 0 }
        $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
        if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
        if ($req.selector) {
            $matches = @(Find-MatchingControls $win $req.selector)
            if ($matches.Count -gt 0) { try { $matches[0].SetFocus() } catch {}; Start-Sleep -Milliseconds 40 }
        }
        $fgRes2 = Assert-TargetForeground $winHwnd $targetPid $false
        if (-not $fgRes2.ok) { $fgRes2 | ConvertTo-Json -Compress; exit 0 }
        $fgHwndOut = $fgRes2.foreground_hwnd
        $fgPidOut = $fgRes2.foreground_pid
    }
    $sk = [string]$req.sendkeys_expr
    $rep = if ($req.repeat -and [int]$req.repeat -gt 1) { [int]$req.repeat } else { 1 }
    for ($i = 0; $i -lt $rep; $i++) {
        if (-not $allowGlobal) {
            $fgLoop = Assert-TargetForeground $winHwnd $targetPid $false
            if (-not $fgLoop.ok) {
                @{ ok = $false; focus_blocked = $true; focus_lost = $true; hwnd = $winHwnd; dispatched_repeats = $i; foreground_hwnd = $fgLoop.foreground_hwnd; foreground_pid = $fgLoop.foreground_pid; error = "Focus lost during send_keys repeat $i/${rep}: $($fgLoop.error)" } | ConvertTo-Json -Compress
                exit 0
            }
        }
        [System.Windows.Forms.SendKeys]::SendWait($sk)
        if ($rep -gt 1) { Start-Sleep -Milliseconds 40 }
    }
    $fgPostKeys = if (-not $allowGlobal) { Assert-TargetForeground $winHwnd $targetPid $false } else { @{ ok = $true; foreground_hwnd = 0; foreground_pid = 0 } }
    @{ ok = $true; method = if ($allowGlobal) { 'DeclaredGlobalActivation' } else { 'FocusSendKeys' }; hwnd = $winHwnd; sendkeys = $sk; repeat = $rep; foreground_hwnd = $fgHwndOut; foreground_pid = $fgPidOut; post_dispatch_foreground_hwnd = $fgPostKeys.foreground_hwnd; post_dispatch_foreground_pid = $fgPostKeys.foreground_pid; focus_lost_after_dispatch = (-not $fgPostKeys.ok) } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'scroll') {
    $rootChk = Test-AuthorizedRoot $req $winHwnd
    if (-not $rootChk.ok) { $rootChk | ConvertTo-Json -Compress; exit 0 }
    $dir = if ($req.direction) { ([string]$req.direction).ToLower() } else { 'down' }
    $amount = if ($req.amount) { [int]$req.amount } else { 3 }
    $mode = if ($req.mode) { ([string]$req.mode).ToLower() } else { 'wheel' }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    if ($mode -eq 'keys') {
        $sk = if ($dir -eq 'up') { '+{PGUP}' } else { '+{PGDN}' }
        for ($i = 0; $i -lt $amount; $i++) { [System.Windows.Forms.SendKeys]::SendWait($sk); Start-Sleep -Milliseconds 40 }
        @{ ok = $true; method = 'FocusScrollKeys'; direction = $dir; amount = $amount } | ConvertTo-Json -Compress
        exit 0
    }
    $cx = $winRect.left + [int]($winRect.width / 2); $cy = $winRect.top + [int]($winRect.height / 2)
    if ($req.selector) {
        $matches = @(Find-MatchingControls $win $req.selector)
        if ($matches.Count -gt 0) {
            $d = Describe-Element $matches[0] $winRect
            if ($null -ne $d.bounds) { $cx = $d.bounds.left + [int]($d.bounds.width / 2); $cy = $d.bounds.top + [int]($d.bounds.height / 2) }
        }
    }
    if ($cx -le $winRect.left -or $cx -ge $winRect.right -or $cy -le $winRect.top -or $cy -ge $winRect.bottom) {
        @{ ok = $false; error = "Scroll target ($cx, $cy) outside target window bounds" } | ConvertTo-Json -Compress; exit 0
    }
    [UtavoWin32]::SetCursorPos($cx, $cy) | Out-Null; Start-Sleep -Milliseconds 30
    $delta = if ($dir -eq 'up') { 120 * $amount } else { -120 * $amount }
    [UtavoWin32]::mouse_event(0x0800, 0, 0, $delta, [UIntPtr]::Zero)
    @{ ok = $true; method = 'MouseWheel'; direction = $dir; amount = $amount; screen_point = @{ x = $cx; y = $cy } } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}

if ($op -eq 'select') {
    $rootChk = Test-AuthorizedRoot $req $winHwnd
    if (-not $rootChk.ok) { $rootChk | ConvertTo-Json -Compress; exit 0 }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    $sx = $winRect.left + [int]$req.start_x; $sy = $winRect.top + [int]$req.start_y
    $ex = $winRect.left + [int]$req.end_x; $ey = $winRect.top + [int]$req.end_y
    if ($sx -lt $winRect.left -or $sx -gt $winRect.right -or $sy -lt $winRect.top -or $sy -gt $winRect.bottom -or
        $ex -lt $winRect.left -or $ex -gt $winRect.right -or $ey -lt $winRect.top -or $ey -gt $winRect.bottom) {
        @{ ok = $false; error = "Selection coordinates outside target window bounds" } | ConvertTo-Json -Compress; exit 0
    }
    $fgPre = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgPre.ok) { $fgPre | ConvertTo-Json -Compress; exit 0 }
    [UtavoWin32]::SetCursorPos($sx, $sy) | Out-Null; Start-Sleep -Milliseconds 30
    [UtavoWin32]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 40
    $fgMid = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgMid.ok) {
        [UtavoWin32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        @{ ok = $false; focus_blocked = $true; focus_lost = $true; released_buttons = $true; foreground_hwnd = $fgMid.foreground_hwnd; foreground_pid = $fgMid.foreground_pid; error = "Focus lost during drag select; released mouse button safely" } | ConvertTo-Json -Compress
        exit 0
    }
    [UtavoWin32]::SetCursorPos($ex, $ey) | Out-Null; Start-Sleep -Milliseconds 60
    [UtavoWin32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    @{ ok = $true; method = 'MouseDragSelect'; start = @{ x = $sx; y = $sy }; end = @{ x = $ex; y = $ey }; foreground_hwnd = $fgPre.foreground_hwnd; foreground_pid = $fgPre.foreground_pid } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}

if ($op -eq 'click' -and $null -ne $req.rel_x -and $null -ne $req.rel_y) {
    $rootChk = Test-AuthorizedRoot $req $winHwnd
    if (-not $rootChk.ok) { $rootChk | ConvertTo-Json -Compress; exit 0 }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    $cx = $winRect.left + [int]$req.rel_x; $cy = $winRect.top + [int]$req.rel_y
    if ($cx -lt $winRect.left -or $cx -gt $winRect.right -or $cy -lt $winRect.top -or $cy -gt $winRect.bottom) {
        @{ ok = $false; error = "Click coordinate ($cx, $cy) outside target window bounds" } | ConvertTo-Json -Compress; exit 0
    }
    [UtavoWin32]::SetCursorPos($cx, $cy) | Out-Null; Start-Sleep -Milliseconds 30
    $fgNow = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgNow.ok) {
        @{ ok = $false; focus_blocked = $true; focus_lost = $true; foreground_hwnd = $fgNow.foreground_hwnd; foreground_pid = $fgNow.foreground_pid; error = "Focus lost during cursor positioning before click dispatch" } | ConvertTo-Json -Compress
        exit 0
    }
    [UtavoWin32]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [UtavoWin32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    $fgPost = Assert-TargetForeground $winHwnd $targetPid $false
    @{ ok = $true; method = 'MouseClickCoords'; screen_point = @{ x = $cx; y = $cy }; foreground_hwnd = $fgNow.foreground_hwnd; foreground_pid = $fgNow.foreground_pid; post_click_foreground_hwnd = $fgPost.foreground_hwnd; post_click_foreground_pid = $fgPost.foreground_pid } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}

$matches = @(Find-MatchingControls $win $req.selector)
if ($matches.Count -eq 0) { @{ ok = $false; error = "Control not found matching selector"; hwnd = $winHwnd; title = $winTitle } | ConvertTo-Json -Compress; exit 0 }
$idx = if ($null -ne $req.selector.index) { [int]$req.selector.index } else { 0 }
if ($idx -ge $matches.Count) { @{ ok = $false; error = "Selector index $idx out of range (found $($matches.Count))" } | ConvertTo-Json -Compress; exit 0 }
$el = $matches[$idx]

if ($op -eq 'read_control_state') {
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

function Resolve-ElementDispatchIdentity($elem, [int64]$fallbackWinHwnd) {
    $uPid = $null; $uHwnd = $null; $controlHwnd = $null; $rootHwnd = $null
    $deskHwnd = [int64][UtavoWin32]::GetDesktopWindow()
    $ancList = New-Object System.Collections.Generic.List[int64]
    try { $rawPid = [int]$elem.Current.ProcessId; if ($rawPid -gt 0) { $uPid = $rawPid } } catch {}
    try {
        $rawHwnd = [int64]$elem.Current.NativeWindowHandle
        if ($rawHwnd -gt 0) {
            $uHwnd = $rawHwnd
            $controlHwnd = $rawHwnd
            $ancList.Add($rawHwnd)
        }
    } catch {}
    try {
        $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
        $cur = $elem; $hops = 0
        while ($null -ne $cur -and $hops -lt 24) {
            $cur = $walker.GetParent($cur); $hops += 1
            if ($null -eq $cur) { break }
            $pHwnd = [int64]$cur.Current.NativeWindowHandle
            if ($pHwnd -gt 0) {
                if ($pHwnd -eq $deskHwnd) { break }
                if ($null -eq $uHwnd) {
                    $uHwnd = $pHwnd
                    if ($null -eq $uPid) { $pPid = [int]$cur.Current.ProcessId; if ($pPid -gt 0) { $uPid = $pPid } }
                }
                if (-not $ancList.Contains($pHwnd)) { $ancList.Add($pHwnd) }
            }
        }
    } catch {}
    if ($null -ne $uHwnd -and $uHwnd -gt 0) {
        try {
            $winAnc = [int64][UtavoWin32]::GetAncestor([IntPtr]$uHwnd, 2)
            if ($winAnc -gt 0) {
                $rootHwnd = $winAnc
                if (-not $ancList.Contains($winAnc)) { $ancList.Add($winAnc) }
            }
        } catch {}
        try {
            $hCur = [IntPtr]$uHwnd; $whops = 0
            while ($hCur -ne [IntPtr]::Zero -and $whops -lt 24) {
                $whops += 1
                $hPar = [UtavoWin32]::GetAncestor($hCur, 1)
                if ($hPar -eq [IntPtr]::Zero -or $hPar -eq $hCur) { break }
                $hPar64 = [int64]$hPar
                if ($hPar64 -eq $deskHwnd) { break }
                if (-not $ancList.Contains($hPar64)) { $ancList.Add($hPar64) }
                $hCur = $hPar
            }
        } catch {}
    }
    if ($null -eq $rootHwnd -and $ancList.Count -gt 0) {
        $rootHwnd = $ancList[$ancList.Count - 1]
    }
    if ($null -eq $uHwnd -and $fallbackWinHwnd -gt 0 -and $null -ne $uPid) {
        $wOwner = [uint32]0
        [void][UtavoWin32]::GetWindowThreadProcessId([IntPtr]$fallbackWinHwnd, [ref]$wOwner)
        if ([int]$wOwner -eq $uPid) {
            $uHwnd = $fallbackWinHwnd
            if ($null -eq $rootHwnd) { $rootHwnd = $fallbackWinHwnd }
            if (-not $ancList.Contains($fallbackWinHwnd)) { $ancList.Add($fallbackWinHwnd) }
        }
    }
    $fgHwnd = [int64][UtavoWin32]::GetForegroundWindow(); $fgPid = $null
    if ($fgHwnd -gt 0) {
        $fp = [uint32]0; [void][UtavoWin32]::GetWindowThreadProcessId([IntPtr]$fgHwnd, [ref]$fp)
        if ($fp -gt 0) { $fgPid = [int]$fp }
    } else { $fgHwnd = $null }
    return @{ uia_target_pid = $uPid; uia_target_hwnd = $uHwnd; control_hwnd = $controlHwnd; windowless_element = ($null -eq $controlHwnd); root_hwnd = $rootHwnd; ancestor_hwnds = @($ancList.ToArray()); foreground_hwnd = $fgHwnd; foreground_pid = $fgPid }
}

function Test-PreDispatchWindowScope($elId, $req, [int]$targetPid, [int64]$winHwnd) {
    $rootChk = Test-AuthorizedRoot $req $winHwnd
    if (-not $rootChk.ok) { return $rootChk }
    $authRoot = [int64]$rootChk.root
    if ($targetPid -gt 0 -and $null -ne $elId.uia_target_pid -and [int]$elId.uia_target_pid -ne $targetPid) {
        return @{ ok = $false; focus_blocked = $true; pre_dispatch_rejected = $true; reason_code = 'UNAUTHORIZED_PID_SCOPE'; error = "Pre-dispatch rejected: element pid=$($elId.uia_target_pid) != authorized pid=$targetPid" }
    }
    if ($null -ne $req.expected_control_hwnd -and [int64]$req.expected_control_hwnd -gt 0) {
        if ($null -eq $elId.control_hwnd -or [int64]$elId.control_hwnd -ne [int64]$req.expected_control_hwnd) {
            return @{ ok = $false; focus_blocked = $true; pre_dispatch_rejected = $true; reason_code = 'REPLACED_CONTROL_HWND'; error = "Pre-dispatch rejected: control_hwnd=$($elId.control_hwnd) != expected=$($req.expected_control_hwnd)" }
        }
    }
    if ($authRoot -gt 0) {
        if ($null -eq $elId.root_hwnd -or [int64]$elId.root_hwnd -ne $authRoot) {
            return @{ ok = $false; focus_blocked = $true; pre_dispatch_rejected = $true; reason_code = 'UNAUTHORIZED_WINDOW_SCOPE'; error = "Pre-dispatch rejected: element root_hwnd=$($elId.root_hwnd) != authorized_root_hwnd=$authRoot" }
        }
        if ($null -ne $elId.control_hwnd -and [int64]$elId.control_hwnd -gt 0) {
            $gaRoot = [int64][UtavoWin32]::GetAncestor([IntPtr]([int64]$elId.control_hwnd), 2)
            if ($gaRoot -ne $authRoot) {
                return @{ ok = $false; focus_blocked = $true; pre_dispatch_rejected = $true; reason_code = 'UNAUTHORIZED_WINDOW_SCOPE'; error = "Pre-dispatch rejected: GA_ROOT($($elId.control_hwnd))=$gaRoot != authorized_root_hwnd=$authRoot" }
            }
        }
    }
    return @{ ok = $true }
}

if ($op -eq 'click' -or $op -eq 'activate_control') {
    $elId = Resolve-ElementDispatchIdentity $el $winHwnd
    $scopeChk = Test-PreDispatchWindowScope $elId $req $targetPid $winHwnd
    if (-not $scopeChk.ok) {
        $scopeChk['uia_target_pid'] = $elId.uia_target_pid
        $scopeChk['uia_target_hwnd'] = $elId.uia_target_hwnd
        $scopeChk['control_hwnd'] = $elId.control_hwnd
        $scopeChk['windowless_element'] = $elId.windowless_element
        $scopeChk['root_hwnd'] = $elId.root_hwnd
        $scopeChk['ancestor_hwnds'] = $elId.ancestor_hwnds
        $scopeChk | ConvertTo-Json -Depth 6 -Compress; exit 0
    }
    if (-not $req.force_mouse) {
        $ip = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$ip)) {
            $ip.Invoke(); @{ ok = $true; method = 'InvokePattern'; dispatch_channel = 'uia_pattern'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elId.uia_target_hwnd; control_hwnd = $elId.control_hwnd; windowless_element = $elId.windowless_element; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
        }
        $sp = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$sp)) {
            $sp.Select(); @{ ok = $true; method = 'SelectionItemPattern'; dispatch_channel = 'uia_pattern'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elId.uia_target_hwnd; control_hwnd = $elId.control_hwnd; windowless_element = $elId.windowless_element; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
        }
        $tp = $null
        if ($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$tp)) {
            $tp.Toggle(); @{ ok = $true; method = 'TogglePattern'; dispatch_channel = 'uia_pattern'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elId.uia_target_hwnd; control_hwnd = $elId.control_hwnd; windowless_element = $elId.windowless_element; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
        }
        $elHwnd = [int64]$el.Current.NativeWindowHandle
        if ($elHwnd -gt 0 -and (Resolve-ControlType $el.Current) -eq 'Button') {
            [UtavoWin32]::SendMessage([IntPtr]$elHwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
            @{ ok = $true; method = 'Win32_BM_CLICK'; dispatch_channel = 'win32_message'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elHwnd; control_hwnd = $elHwnd; windowless_element = $false; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
        }
    }
    $d = Describe-Element $el $winRect
    if ($null -ne $d.bounds) {
        $fgRes = Assert-TargetForeground $winHwnd $targetPid ([bool]$req.bring_to_front)
        if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
        $cx = $d.bounds.left + [int]($d.bounds.width / 2); $cy = $d.bounds.top + [int]($d.bounds.height / 2)
        if ($cx -ge $winRect.left -and $cx -le $winRect.right -and $cy -ge $winRect.top -and $cy -le $winRect.bottom) {
            $preMouseId = Resolve-ElementDispatchIdentity $el $winHwnd
            $preMouseScope = Test-PreDispatchWindowScope $preMouseId $req $targetPid $winHwnd
            if (-not $preMouseScope.ok) { $preMouseScope | ConvertTo-Json -Depth 6 -Compress; exit 0 }
            [UtavoWin32]::SetCursorPos($cx, $cy) | Out-Null; Start-Sleep -Milliseconds 30
            $fgMouseNow = Assert-TargetForeground $winHwnd $targetPid $false
            if (-not $fgMouseNow.ok) { $fgMouseNow | ConvertTo-Json -Compress; exit 0 }
            [UtavoWin32]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
            [UtavoWin32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
            $postId = Resolve-ElementDispatchIdentity $el $winHwnd
            @{ ok = $true; method = 'MouseClickBounds'; dispatch_channel = 'win32_mouse'; screen_point = @{ x = $cx; y = $cy }; uia_target_pid = $postId.uia_target_pid; uia_target_hwnd = $postId.uia_target_hwnd; foreground_hwnd = $postId.foreground_hwnd; foreground_pid = $postId.foreground_pid; control = $d } | ConvertTo-Json -Depth 6 -Compress; exit 0
        }
    }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    try { $el.SetFocus() } catch {}
    Start-Sleep -Milliseconds 60
    $fgRes2 = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgRes2.ok -or (-not $el.Current.HasKeyboardFocus)) {
        @{ ok = $false; focus_blocked = $true; error = "Focus safety violation before SendKeys: hasFocus=$($el.Current.HasKeyboardFocus)" } | ConvertTo-Json -Compress; exit 0
    }
    $preEnterId = Resolve-ElementDispatchIdentity $el $winHwnd
    $preEnterScope = Test-PreDispatchWindowScope $preEnterId $req $targetPid $winHwnd
    if (-not $preEnterScope.ok) { $preEnterScope | ConvertTo-Json -Depth 6 -Compress; exit 0 }
    [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
    $postId2 = Resolve-ElementDispatchIdentity $el $winHwnd
    @{ ok = $true; method = 'FocusSendKeys'; dispatch_channel = 'keyboard_sendkeys'; uia_target_pid = $postId2.uia_target_pid; uia_target_hwnd = $postId2.uia_target_hwnd; foreground_hwnd = $postId2.foreground_hwnd; foreground_pid = $postId2.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
}

if ($op -eq 'enter_text') {
    $txt = [string]$req.value
    $elId = Resolve-ElementDispatchIdentity $el $winHwnd
    $scopeChk = Test-PreDispatchWindowScope $elId $req $targetPid $winHwnd
    if (-not $scopeChk.ok) {
        $scopeChk['uia_target_pid'] = $elId.uia_target_pid
        $scopeChk['uia_target_hwnd'] = $elId.uia_target_hwnd
        $scopeChk['control_hwnd'] = $elId.control_hwnd
        $scopeChk['windowless_element'] = $elId.windowless_element
        $scopeChk['root_hwnd'] = $elId.root_hwnd
        $scopeChk['ancestor_hwnds'] = $elId.ancestor_hwnds
        $scopeChk | ConvertTo-Json -Depth 6 -Compress; exit 0
    }
    $vp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        $vp.SetValue($txt); @{ ok = $true; method = 'ValuePattern'; dispatch_channel = 'uia_pattern'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elId.uia_target_hwnd; control_hwnd = $elId.control_hwnd; windowless_element = $elId.windowless_element; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
    }
    $elHwnd = [int64]$el.Current.NativeWindowHandle
    if ($elHwnd -gt 0) {
        [UtavoWin32]::SendMessage([IntPtr]$elHwnd, 0x000C, [IntPtr]::Zero, $txt) | Out-Null
        @{ ok = $true; method = 'Win32_WM_SETTEXT'; dispatch_channel = 'win32_message'; uia_target_pid = $elId.uia_target_pid; uia_target_hwnd = $elHwnd; control_hwnd = $elHwnd; windowless_element = $false; root_hwnd = $elId.root_hwnd; ancestor_hwnds = $elId.ancestor_hwnds; foreground_hwnd = $elId.foreground_hwnd; foreground_pid = $elId.foreground_pid; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
    }
    $fgRes = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgRes.ok) { $fgRes | ConvertTo-Json -Compress; exit 0 }
    try { $el.SetFocus() } catch {}
    Start-Sleep -Milliseconds 60
    $fgRes2 = Assert-TargetForeground $winHwnd $targetPid $false
    if (-not $fgRes2.ok -or (-not $el.Current.HasKeyboardFocus)) {
        @{ ok = $false; focus_blocked = $true; error = "Focus safety violation before SendKeys: hasFocus=$($el.Current.HasKeyboardFocus)" } | ConvertTo-Json -Compress; exit 0
    }
    $preTextId = Resolve-ElementDispatchIdentity $el $winHwnd
    $preTextScope = Test-PreDispatchWindowScope $preTextId $req $targetPid $winHwnd
    if (-not $preTextScope.ok) { $preTextScope | ConvertTo-Json -Depth 6 -Compress; exit 0 }
    if ($null -eq $req.clear_first -or [bool]$req.clear_first) { [System.Windows.Forms.SendKeys]::SendWait('^a'); Start-Sleep -Milliseconds 40 }
    $escaped = $txt -replace '([+^%~(){}\[\]])', '{$1}'
    [System.Windows.Forms.SendKeys]::SendWait($escaped)
    @{ ok = $true; method = 'FocusSendKeys'; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
}

if ($op -eq 'select_option') {
    $elId = Resolve-ElementDispatchIdentity $el $winHwnd
    $scopeChk = Test-PreDispatchWindowScope $elId $req $targetPid $winHwnd
    if (-not $scopeChk.ok) { $scopeChk | ConvertTo-Json -Depth 6 -Compress; exit 0 }
    $wantVal = [string]$req.value
    $vp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        try { $vp.SetValue($wantVal); @{ ok = $true; method = 'ValuePattern'; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0 } catch {}
    }
    $ecp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$ecp)) {
        $ecp.Expand(); Start-Sleep -Milliseconds 150
        $items = $el.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($it in $items) {
            if ([string]$it.Current.Name -eq $wantVal) {
                $sip = $null
                if ($it.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$sip)) {
                    $sip.Select(); try { $ecp.Collapse() } catch {}
                    @{ ok = $true; method = 'ExpandAndSelect'; control = (Describe-Element $el $winRect) } | ConvertTo-Json -Depth 6 -Compress; exit 0
                }
            }
        }
        try { $ecp.Collapse() } catch {}
    }
    @{ ok = $false; error = "Option '$wantVal' could not be selected" } | ConvertTo-Json -Compress; exit 0
}

@{ ok = $false; error = "Unknown UIA op '$op'" } | ConvertTo-Json -Compress
""".replace("__PAYLOAD__", encoded)
    tmp_ps1 = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".ps1", encoding="utf-8-sig", delete=False) as tf:
            tf.write(ps)
            tmp_ps1 = tf.name
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", tmp_ps1],
            capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
        raw = r.stdout.strip()
        if raw:
            return json.loads(raw.splitlines()[-1])
        return {"ok": False, "error": r.stderr.strip() or f"UIA helper exited {r.returncode}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"UIA operation '{payload.get('op')}' timed out after {timeout}s", "timeout": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        if tmp_ps1:
            try:
                os.unlink(tmp_ps1)
            except OSError:
                pass


def enumerate_windows_topology(
    allowed_pids: list[int] | None = None,
    include_foreign: bool = False,
) -> Dict[str, Any]:
    """Fast Win32 multi-window topology & overlay classification (no PowerShell spawn)."""
    if os.name != "nt":
        return {
            "ok": False,
            "error": "enumerate_windows_topology is only supported on Windows",
            "target_windows": [],
            "overlay_windows": [],
            "foreign_windows": [],
        }

    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    try:
        dwmapi = ctypes.windll.dwmapi
    except Exception:
        dwmapi = None

    GWL_EXSTYLE = -20
    WS_EX_TOPMOST = 0x00000008
    WS_EX_TRANSPARENT = 0x00000020
    WS_EX_TOOLWINDOW = 0x00000080
    WS_EX_LAYERED = 0x00080000
    WS_EX_NOACTIVATE = 0x08000000
    DWMWA_EXTENDED_FRAME_BOUNDS = 9
    DWMWA_CLOAKED = 14

    allowed_set = {int(p) for p in (allowed_pids or []) if int(p) > 0}

    fg_hwnd = int(user32.GetForegroundWindow() or 0)
    fg_pid_v = wintypes.DWORD(0)
    if fg_hwnd:
        user32.GetWindowThreadProcessId(wintypes.HWND(fg_hwnd), ctypes.byref(fg_pid_v))
    fg_pid = int(fg_pid_v.value)

    def _get_text(hwnd: int) -> str:
        length = int(user32.GetWindowTextLengthW(wintypes.HWND(hwnd)) or 0)
        if length <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(wintypes.HWND(hwnd), buf, length + 1)
        return buf.value

    def _get_class(hwnd: int) -> str:
        buf = ctypes.create_unicode_buffer(256)
        n = int(user32.GetClassNameW(wintypes.HWND(hwnd), buf, 256) or 0)
        return buf.value[:n] if n > 0 else ""

    def _get_rect(hwnd: int) -> Dict[str, int]:
        rc = wintypes.RECT()
        got = False
        if dwmapi is not None:
            try:
                hr = dwmapi.DwmGetWindowAttribute(
                    wintypes.HWND(hwnd),
                    wintypes.DWORD(DWMWA_EXTENDED_FRAME_BOUNDS),
                    ctypes.byref(rc),
                    ctypes.sizeof(rc),
                )
                got = (hr == 0)
            except Exception:
                got = False
        if not got:
            user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rc))
        return {
            "left": int(rc.left),
            "top": int(rc.top),
            "right": int(rc.right),
            "bottom": int(rc.bottom),
            "width": max(0, int(rc.right) - int(rc.left)),
            "height": max(0, int(rc.bottom) - int(rc.top)),
        }

    def _is_cloaked(hwnd: int) -> bool:
        if dwmapi is None:
            return False
        cloaked = wintypes.DWORD(0)
        try:
            hr = dwmapi.DwmGetWindowAttribute(
                wintypes.HWND(hwnd),
                wintypes.DWORD(DWMWA_CLOAKED),
                ctypes.byref(cloaked),
                ctypes.sizeof(cloaked),
            )
            return hr == 0 and int(cloaked.value) != 0
        except Exception:
            return False

    def _get_dpi(hwnd: int) -> int:
        try:
            fn = getattr(user32, "GetDpiForWindow", None)
            if fn is not None:
                val = int(fn(wintypes.HWND(hwnd)) or 0)
                if val > 0:
                    return val
        except Exception:
            pass
        return 96

    def _ex_flags(ex_style: int) -> list[str]:
        flags: list[str] = []
        if ex_style & WS_EX_NOACTIVATE:
            flags.append("WS_EX_NOACTIVATE")
        if ex_style & WS_EX_TRANSPARENT:
            flags.append("WS_EX_TRANSPARENT")
        if ex_style & WS_EX_TOPMOST:
            flags.append("WS_EX_TOPMOST")
        if ex_style & WS_EX_TOOLWINDOW:
            flags.append("WS_EX_TOOLWINDOW")
        if ex_style & WS_EX_LAYERED:
            flags.append("WS_EX_LAYERED")
        return flags

    target_windows: list[Dict[str, Any]] = []
    overlay_windows: list[Dict[str, Any]] = []
    foreign_windows: list[Dict[str, Any]] = []
    total_visible = 0

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd_val: int, _lparam: int) -> bool:
        nonlocal total_visible
        hwnd = int(hwnd_val)
        visible = bool(user32.IsWindowVisible(wintypes.HWND(hwnd)))
        if not visible:
            return True
        total_visible += 1
        pid_v = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid_v))
        pid = int(pid_v.value)
        owned = (pid in allowed_set) if allowed_set else False
        if not owned and not include_foreign and hwnd != fg_hwnd:
            return True
        title = _get_text(hwnd)
        cls = _get_class(hwnd)
        iconic = bool(user32.IsIconic(wintypes.HWND(hwnd)))
        cloaked = _is_cloaked(hwnd)
        rect = _get_rect(hwnd)
        dpi = _get_dpi(hwnd)
        ex_style = int(user32.GetWindowLongW(wintypes.HWND(hwnd), GWL_EXSTYLE) or 0)
        flags = _ex_flags(ex_style)
        is_overlay = any(f in flags for f in ("WS_EX_NOACTIVATE", "WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_TOOLWINDOW", "WS_EX_LAYERED"))
        entry = {
            "hwnd": hwnd,
            "pid": pid,
            "title": title,
            "class_name": cls,
            "visible": visible,
            "iconic": iconic,
            "cloaked": cloaked,
            "rect": rect,
            "dpi": dpi,
            "dpi_scale": round(dpi / 96.0, 4),
            "ex_style": ex_style,
            "ex_style_flags": flags,
            "is_overlay_candidate": is_overlay,
            "is_foreground": (hwnd == fg_hwnd),
            "owned_by_target": owned,
        }
        if owned:
            target_windows.append(entry)
            if is_overlay and not cloaked:
                overlay_windows.append(entry)
        elif include_foreign:
            foreign_windows.append(entry)
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    fg_owned = (fg_pid in allowed_set) if allowed_set else False
    return {
        "ok": True,
        "foreground_hwnd": fg_hwnd,
        "foreground_pid": fg_pid,
        "foreground_title": _get_text(fg_hwnd) if fg_hwnd else "",
        "foreground_owned_by_target": fg_owned,
        "foreign_foreground": (fg_hwnd != 0 and bool(allowed_set) and not fg_owned),
        "allowed_pids": sorted(allowed_set),
        "target_windows": target_windows,
        "overlay_windows": overlay_windows,
        "foreign_windows": foreign_windows if include_foreign else [],
        "total_visible_windows": total_visible,
    }


def discover_owned_windows_all(
    allowed_pids: list[int],
    *,
    title_contains: str = "",
) -> Dict[str, Any]:
    """Enumerate BOTH visible and hidden/minimized/cloaked top-level windows strictly owned by allowed_pids.

    Never inspects or activates windows owned by unrelated processes.
    """
    if os.name != "nt":
        return {"ok": False, "error": "Windows-only operation", "visible_windows": [], "hidden_windows": []}
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    try:
        dwmapi = ctypes.windll.dwmapi
    except Exception:
        dwmapi = None

    allowed_set = {int(p) for p in allowed_pids if int(p) > 0}
    if not allowed_set:
        return {"ok": True, "visible_windows": [], "hidden_windows": [], "allowed_pids": []}

    title_filter = (title_contains or "").strip().lower()

    def _get_text(hwnd: int) -> str:
        length = user32.GetWindowTextLengthW(wintypes.HWND(hwnd))
        if length <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(length + 2)
        user32.GetWindowTextW(wintypes.HWND(hwnd), buf, length + 1)
        return buf.value

    def _get_class(hwnd: int) -> str:
        buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(wintypes.HWND(hwnd), buf, 255)
        return buf.value

    class _RECT(ctypes.Structure):
        _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

    def _get_rect(hwnd: int) -> Dict[str, int]:
        r = _RECT()
        if user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(r)):
            return {
                "left": int(r.left),
                "top": int(r.top),
                "right": int(r.right),
                "bottom": int(r.bottom),
                "width": max(0, int(r.right - r.left)),
                "height": max(0, int(r.bottom - r.top)),
            }
        return {"left": 0, "top": 0, "right": 0, "bottom": 0, "width": 0, "height": 0}

    def _is_cloaked(hwnd: int) -> bool:
        if dwmapi is None:
            return False
        cloaked = wintypes.DWORD(0)
        try:
            hr = dwmapi.DwmGetWindowAttribute(wintypes.HWND(hwnd), 14, ctypes.byref(cloaked), ctypes.sizeof(cloaked))
            return hr == 0 and int(cloaked.value) != 0
        except Exception:
            return False

    visible_windows: list[Dict[str, Any]] = []
    hidden_windows: list[Dict[str, Any]] = []
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd_val: int, _lparam: int) -> bool:
        hwnd = int(hwnd_val)
        pid_v = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid_v))
        pid = int(pid_v.value)
        if pid not in allowed_set:
            return True
        title = _get_text(hwnd)
        cls = _get_class(hwnd)
        if title_filter and title_filter not in title.lower():
            return True
        visible = bool(user32.IsWindowVisible(wintypes.HWND(hwnd)))
        iconic = bool(user32.IsIconic(wintypes.HWND(hwnd)))
        cloaked = _is_cloaked(hwnd)
        rect = _get_rect(hwnd)
        entry = {
            "hwnd": hwnd,
            "pid": pid,
            "title": title,
            "class_name": cls,
            "visible": visible,
            "iconic": iconic,
            "cloaked": cloaked,
            "rect": rect,
        }
        if visible and not cloaked and not iconic and rect["width"] > 0 and rect["height"] > 0:
            visible_windows.append(entry)
        else:
            hidden_windows.append(entry)
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return {
        "ok": True,
        "allowed_pids": sorted(allowed_set),
        "visible_windows": visible_windows,
        "hidden_windows": hidden_windows,
        "activation_required": len(visible_windows) == 0 and len(hidden_windows) > 0,
    }


def activate_owned_window(
    hwnd: int,
    allowed_pids: list[int],
) -> Dict[str, Any]:
    """Safely show/restore and focus a verified owned window. Refuses any unowned HWND."""
    if os.name != "nt":
        return {"ok": False, "error": "Windows-only operation"}
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    allowed_set = {int(p) for p in allowed_pids if int(p) > 0}
    if not hwnd or not user32.IsWindow(wintypes.HWND(hwnd)):
        return {"ok": False, "error": f"Invalid window handle hwnd={hwnd}"}
    pid_v = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid_v))
    owner_pid = int(pid_v.value)
    if owner_pid not in allowed_set:
        return {
            "ok": False,
            "error": f"Refusing to activate unowned window hwnd={hwnd} (owner_pid={owner_pid}, allowed={sorted(allowed_set)})",
        }
    SW_SHOW = 5
    SW_RESTORE = 9
    if user32.IsIconic(wintypes.HWND(hwnd)):
        user32.ShowWindow(wintypes.HWND(hwnd), SW_RESTORE)
    else:
        user32.ShowWindow(wintypes.HWND(hwnd), SW_SHOW)
    fg_hwnd = user32.GetForegroundWindow()
    fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
    tgt_tid = user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), None)
    cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
    attached_fg = False
    attached_tgt = False
    try:
        if fg_tid and fg_tid != cur_tid:
            attached_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
        if tgt_tid and tgt_tid != cur_tid and tgt_tid != fg_tid:
            attached_tgt = bool(user32.AttachThreadInput(cur_tid, tgt_tid, True))
        user32.BringWindowToTop(wintypes.HWND(hwnd))
        user32.SetForegroundWindow(wintypes.HWND(hwnd))
    finally:
        if attached_tgt:
            user32.AttachThreadInput(cur_tid, tgt_tid, False)
        if attached_fg:
            user32.AttachThreadInput(cur_tid, fg_tid, False)
    visible = bool(user32.IsWindowVisible(wintypes.HWND(hwnd)))
    return {
        "ok": visible,
        "hwnd": int(hwnd),
        "owner_pid": owner_pid,
        "visible": visible,
        "method": "win32_show_owned_window",
    }
