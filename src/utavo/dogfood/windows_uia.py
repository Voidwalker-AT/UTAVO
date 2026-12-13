"""Windows UI Automation (.NET UIAutomationClient) & Win32 target-window screenshot bridge."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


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
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
}
"@
$req = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("__PAYLOAD__")) | ConvertFrom-Json
$AE = [System.Windows.Automation.AutomationElement]
$PC = [System.Windows.Automation.PropertyCondition]
$TW = [System.Windows.Automation.TreeScope]
$root = $AE::RootElement

function Get-TargetWindows($targetPid, $titleContains) {
    $wins = @()
    $cond = if ($targetPid -gt 0) { New-Object $PC($AE::ProcessIdProperty, [int]$targetPid) } else { [System.Windows.Automation.Condition]::TrueCondition }
    $found = $root.FindAll($TW::Children, $cond)
    foreach ($el in $found) {
        try {
            $name = [string]$el.Current.Name
            $hwnd = [int64]$el.Current.NativeWindowHandle
            if ($titleContains -and ($name -notlike "*$titleContains*")) { continue }
            $wins += $el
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
        $map = @{ 'button'='Button'; 'textbox'='Edit'; 'input'='Edit'; 'edit'='Edit'; 'combobox'='ComboBox'; 'dropdown'='ComboBox'; 'checkbox'='CheckBox'; 'label'='Text'; 'text'='Text'; 'tab'='TabItem'; 'listitem'='ListItem'; 'menuitem'='MenuItem'; 'window'='Window' }
        $want = if ($map.ContainsKey($r)) { $map[$r] } else { $sel.role }
        if ($ct.ToLower() -ne $want.ToLower()) { return $false }
    }
    if ($sel.control_type -and ($ct.ToLower() -ne $sel.control_type.ToLower())) { return $false }
    if ($sel.automation_id -and ([string]$c.AutomationId -ne [string]$sel.automation_id)) { return $false }
    if ($sel.name -and ([string]$c.Name -ne [string]$sel.name)) { return $false }
    if ($sel.text -and ([string]$c.Name -notlike "*$($sel.text)*")) { return $false }
    return $true
}

function Find-MatchingControls($win, $sel) {
    $all = $win.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $out = @()
    foreach ($el in $all) {
        try {
            if (Match-Control $el $sel) { $out += $el }
        } catch {}
    }
    return $out
}

function Describe-Element($el) {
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
    return @{
        name = [string]$c.Name
        automation_id = [string]$c.AutomationId
        control_type = $resolvedCt
        is_enabled = [bool]$c.IsEnabled
        is_offscreen = [bool]$c.IsOffscreen
        value = $val
        selected = $selVal
        hwnd = [int64]$c.NativeWindowHandle
    }
}

$op = $req.op
$targetPid = [int]$req.pid
$titleContains = $req.window_title_contains
$wins = @(Get-TargetWindows $targetPid $titleContains)

if ($op -eq 'discover_windows') {
    $res = @()
    foreach ($w in $wins) {
        $res += @{ pid = [int]$w.Current.ProcessId; hwnd = [int64]$w.Current.NativeWindowHandle; title = [string]$w.Current.Name; control_type = ($w.Current.ControlType.ProgrammaticName -replace '^ControlType\.', '') }
    }
    @{ ok = $true; windows = $res } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

function Test-TargetWindow($hwndVal, $expectedPid) {
    if ($hwndVal -le 0) { return @{ ok = $false; error = "Invalid window handle ($hwndVal)" } }
    $ptr = [IntPtr]$hwndVal
    if (-not [UtavoWin32]::IsWindow($ptr)) { return @{ ok = $false; error = "Stale or closed window handle ($hwndVal)" } }
    if ($expectedPid -gt 0) {
        [uint32]$wPid = 0
        [UtavoWin32]::GetWindowThreadProcessId($ptr, [ref]$wPid) | Out-Null
        if ([int]$wPid -ne [int]$expectedPid) {
            return @{ ok = $false; error = "Window handle ($hwndVal) belongs to pid=$wPid, expected pid=$expectedPid" }
        }
    }
    return @{ ok = $true }
}

$win = $null
if ($req.hwnd -and [int64]$req.hwnd -gt 0) {
    $chk = Test-TargetWindow ([int64]$req.hwnd) $targetPid
    if (-not $chk.ok) {
        @{ ok = $false; stale_window = $true; error = $chk.error } | ConvertTo-Json -Compress
        exit 0
    }
    try { $win = $AE::FromHandle([IntPtr]([int64]$req.hwnd)) } catch {}
}
if ($null -eq $win) {
    if ($wins.Count -eq 0) {
        @{ ok = $false; error = "No matching window found for pid=$targetPid" } | ConvertTo-Json -Compress
        exit 0
    }
    $win = $wins[0]
}
$winHwnd = [int64]$win.Current.NativeWindowHandle
$winTitle = [string]$win.Current.Name

if ($op -eq 'enumerate_controls') {
    $all = $win.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $controls = @()
    $texts = @()
    foreach ($el in $all) {
        try {
            $d = Describe-Element $el
            $controls += $d
            if ($d.name) { $texts += $d.name }
            if ($d.value) { $texts += [string]$d.value }
        } catch {}
        if ($controls.Count -ge 200) { break }
    }
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; controls = $controls; visible_text = ($texts -join "`n") } | ConvertTo-Json -Depth 6 -Compress
    exit 0
}

if ($op -eq 'detect_error_dialogs') {
    $dialogs = @()
    foreach ($w in $wins) {
        $t = [string]$w.Current.Name
        if ($t -match 'Error|Exception|Fatal|Warning|Crash') {
            $dialogs += @{ hwnd = [int64]$w.Current.NativeWindowHandle; title = $t }
        }
    }
    @{ ok = $true; error_dialogs = $dialogs } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}

if ($op -eq 'capture_screenshot') {
    $outPath = [string]$req.output_path
    $chk = Test-TargetWindow $winHwnd $targetPid
    if (-not $chk.ok) {
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = $chk.error } | ConvertTo-Json -Compress
        exit 0
    }
    if ([UtavoWin32]::IsIconic([IntPtr]$winHwnd)) {
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = 'Target window is minimized; cannot capture target-window screenshot' } | ConvertTo-Json -Compress
        exit 0
    }
    if (-not [UtavoWin32]::IsWindowVisible([IntPtr]$winHwnd)) {
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; error = 'Target window is not visible' } | ConvertTo-Json -Compress
        exit 0
    }
    $rect = New-Object UtavoWin32+RECT
    $got = [UtavoWin32]::GetWindowRect([IntPtr]$winHwnd, [ref]$rect)
    $w = $rect.Right - $rect.Left
    $h = $rect.Bottom - $rect.Top
    if (-not $got -or $w -le 1 -or $h -le 1) {
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; error = "Invalid window dimensions (${w}x${h})" } | ConvertTo-Json -Compress
        exit 0
    }
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $pwOk = [UtavoWin32]::PrintWindow([IntPtr]$winHwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    $g.Dispose()
    if (-not $pwOk) {
        $bmp.Dispose()
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; degraded = $true; error = 'PrintWindow failed; refused silent screen-crop substitution' } | ConvertTo-Json -Compress
        exit 0
    }
    # Verify image is not completely blank / uniform solid color
    $firstPx = $bmp.GetPixel(0, 0).ToArgb()
    $nonUniform = $false
    $stepX = [Math]::Max(1, [int]($w / 12))
    $stepY = [Math]::Max(1, [int]($h / 12))
    for ($px = 0; $px -lt $w -and -not $nonUniform; $px += $stepX) {
        for ($py = 0; $py -lt $h; $py += $stepY) {
            if ($bmp.GetPixel($px, $py).ToArgb() -ne $firstPx) {
                $nonUniform = $true
                break
            }
        }
    }
    if (-not $nonUniform) {
        $bmp.Dispose()
        @{ ok = $false; hwnd = $winHwnd; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; error = 'Captured screenshot is blank or uniform solid color' } | ConvertTo-Json -Compress
        exit 0
    }
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; capture_method = 'win32_print_window'; capture_scope = 'target_window'; width = $w; height = $h; path = $outPath } | ConvertTo-Json -Compress
    exit 0
}

if ($op -eq 'close_window') {
    $wp = $null
    if ($win.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern, [ref]$wp)) {
        $wp.Close()
        @{ ok = $true; hwnd = $winHwnd; closed = $true } | ConvertTo-Json -Compress
    } else {
        @{ ok = $false; error = 'WindowPattern not supported' } | ConvertTo-Json -Compress
    }
    exit 0
}

# Control-targeted operations
$matches = @(Find-MatchingControls $win $req.selector)
if ($matches.Count -eq 0) {
    @{ ok = $false; error = "Control not found matching selector"; hwnd = $winHwnd; title = $winTitle } | ConvertTo-Json -Compress
    exit 0
}
$idx = if ($null -ne $req.selector.index) { [int]$req.selector.index } else { 0 }
if ($idx -ge $matches.Count) {
    @{ ok = $false; error = "Selector index $idx out of range (found $($matches.Count))" } | ConvertTo-Json -Compress
    exit 0
}
$el = $matches[$idx]

if ($op -eq 'read_control_state') {
    @{ ok = $true; hwnd = $winHwnd; title = $winTitle; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'activate_control') {
    $ip = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$ip)) {
        $ip.Invoke()
        @{ ok = $true; method = 'InvokePattern'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $sp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$sp)) {
        $sp.Select()
        @{ ok = $true; method = 'SelectionItemPattern'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $tp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$tp)) {
        $tp.Toggle()
        @{ ok = $true; method = 'TogglePattern'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    # Win32 BM_CLICK fallback for WinForms / native buttons
    $elHwnd = [int64]$el.Current.NativeWindowHandle
    $resolvedCt = Resolve-ControlType $el.Current
    if ($elHwnd -gt 0 -and $resolvedCt -eq 'Button') {
        [UtavoWin32]::SendMessage([IntPtr]$elHwnd, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
        @{ ok = $true; method = 'Win32_BM_CLICK'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    # Focus-guarded fallback: never send keyboard input unless target window owns foreground & control has focus
    try {
        $chk = Test-TargetWindow $winHwnd $targetPid
        if (-not $chk.ok) {
            @{ ok = $false; focus_blocked = $true; error = $chk.error } | ConvertTo-Json -Compress
            exit 0
        }
        if ([UtavoWin32]::IsIconic([IntPtr]$winHwnd)) {
            @{ ok = $false; focus_blocked = $true; error = 'Target window is minimized; refusing keyboard fallback' } | ConvertTo-Json -Compress
            exit 0
        }
        $fg = [UtavoWin32]::GetForegroundWindow()
        [uint32]$fgPid = 0
        if ($fg -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fg, [ref]$fgPid) | Out-Null }
        if ($targetPid -gt 0 -and [int]$fgPid -ne [int]$targetPid) {
            @{ ok = $false; focus_blocked = $true; error = "Focus safety violation: foreground belongs to pid=$fgPid, expected pid=$targetPid" } | ConvertTo-Json -Compress
            exit 0
        }
        $el.SetFocus()
        Start-Sleep -Milliseconds 60
        $fgAfter = [UtavoWin32]::GetForegroundWindow()
        [uint32]$fgPidAfter = 0
        if ($fgAfter -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fgAfter, [ref]$fgPidAfter) | Out-Null }
        if (($targetPid -gt 0 -and [int]$fgPidAfter -ne [int]$targetPid) -or (-not $el.Current.HasKeyboardFocus)) {
            @{ ok = $false; focus_blocked = $true; error = "Focus safety violation before SendKeys: fgPid=$fgPidAfter hasFocus=$($el.Current.HasKeyboardFocus)" } | ConvertTo-Json -Compress
            exit 0
        }
        [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
        @{ ok = $true; method = 'FocusSendKeys'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    } catch {
        @{ ok = $false; error = "Control does not support Invoke/Selection/Toggle: $($_.Exception.Message)" } | ConvertTo-Json -Compress
        exit 0
    }
}

if ($op -eq 'enter_text') {
    $txt = [string]$req.value
    $vp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        $vp.SetValue($txt)
        @{ ok = $true; method = 'ValuePattern'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $elHwnd = [int64]$el.Current.NativeWindowHandle
    if ($elHwnd -gt 0) {
        [UtavoWin32]::SendMessage([IntPtr]$elHwnd, 0x000C, [IntPtr]::Zero, $txt) | Out-Null
        @{ ok = $true; method = 'Win32_WM_SETTEXT'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $chk = Test-TargetWindow $winHwnd $targetPid
    if (-not $chk.ok) {
        @{ ok = $false; focus_blocked = $true; error = $chk.error } | ConvertTo-Json -Compress
        exit 0
    }
    if ([UtavoWin32]::IsIconic([IntPtr]$winHwnd)) {
        @{ ok = $false; focus_blocked = $true; error = 'Target window is minimized; refusing keyboard fallback' } | ConvertTo-Json -Compress
        exit 0
    }
    $fg = [UtavoWin32]::GetForegroundWindow()
    [uint32]$fgPid = 0
    if ($fg -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fg, [ref]$fgPid) | Out-Null }
    if ($targetPid -gt 0 -and [int]$fgPid -ne [int]$targetPid) {
        @{ ok = $false; focus_blocked = $true; error = "Focus safety violation: foreground belongs to pid=$fgPid, expected pid=$targetPid" } | ConvertTo-Json -Compress
        exit 0
    }
    $el.SetFocus()
    Start-Sleep -Milliseconds 60
    $fgAfter = [UtavoWin32]::GetForegroundWindow()
    [uint32]$fgPidAfter = 0
    if ($fgAfter -ne [IntPtr]::Zero) { [UtavoWin32]::GetWindowThreadProcessId($fgAfter, [ref]$fgPidAfter) | Out-Null }
    if (($targetPid -gt 0 -and [int]$fgPidAfter -ne [int]$targetPid) -or (-not $el.Current.HasKeyboardFocus)) {
        @{ ok = $false; focus_blocked = $true; error = "Focus safety violation before SendKeys: fgPid=$fgPidAfter hasFocus=$($el.Current.HasKeyboardFocus)" } | ConvertTo-Json -Compress
        exit 0
    }
    [System.Windows.Forms.SendKeys]::SendWait('^a')
    Start-Sleep -Milliseconds 40
    $escaped = $txt -replace '([+^%~(){}\[\]])', '{$1}'
    [System.Windows.Forms.SendKeys]::SendWait($escaped)
    @{ ok = $true; method = 'FocusSendKeys'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if ($op -eq 'select_option') {
    $wantVal = [string]$req.value
    $vp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
        try {
            $vp.SetValue($wantVal)
            @{ ok = $true; method = 'ValuePattern'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
            exit 0
        } catch {}
    }
    $ecp = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$ecp)) {
        $ecp.Expand()
        Start-Sleep -Milliseconds 150
        $items = $el.FindAll($TW::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($it in $items) {
            if ([string]$it.Current.Name -eq $wantVal) {
                $sip = $null
                if ($it.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$sip)) {
                    $sip.Select()
                    try { $ecp.Collapse() } catch {}
                    @{ ok = $true; method = 'ExpandAndSelect'; control = (Describe-Element $el) } | ConvertTo-Json -Depth 5 -Compress
                    exit 0
                }
            }
        }
        try { $ecp.Collapse() } catch {}
    }
    @{ ok = $false; error = "Option '$wantVal' could not be selected" } | ConvertTo-Json -Compress
    exit 0
}

@{ ok = $false; error = "Unknown UIA op '$op'" } | ConvertTo-Json -Compress
""".replace("__PAYLOAD__", encoded)
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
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
