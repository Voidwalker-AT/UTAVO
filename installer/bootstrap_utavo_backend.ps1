<#
.SYNOPSIS
    Transactional backend bootstrapper for the UTAVO Windows x64 installer.
.DESCRIPTION
    Provisions an app-owned Python 3.12+ virtual environment under <InstallDir>\.venv,
    installs the exact bundled/hash-verified utavo wheel with [dogfood] extras,
    verifies CLI and Dogfood capability health, atomically swaps .venv_staging -> .venv
    with rollback on failure, and exposes utavo.exe + utavo.cmd beside utavo-desktop.exe.
    Never modifies user UTAVO databases under %LOCALAPPDATA%\UTAVO.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDir,

    [Parameter(Mandatory = $true)]
    [string]$WheelPath,

    [string]$Sha256File = "",
    [string]$ExpectedVersion = "1.5.0",
    [string]$PythonExe = "",
    [switch]$SkipNetworkPythonDownload,
    [string]$LogPath = ""
)

$ErrorActionPreference = "Stop"

if (-not $LogPath) {
    $LogPath = Join-Path $InstallDir "install-backend.log"
}
$StatusPath = Join-Path $InstallDir "install-backend-status.json"

function Write-Log {
    param([string]$Message)
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    $line = "[$ts] $Message"
    Add-Content -Path $LogPath -Value $line -Encoding UTF8
    Write-Host $line
}

function Write-Status {
    param([string]$Status, [string]$Detail, [string]$PythonUsed = "")
    $obj = [ordered]@{
        status           = $Status
        expected_version = $ExpectedVersion
        install_dir      = $InstallDir
        wheel_path       = $WheelPath
        python_used      = $PythonUsed
        detail           = $Detail
        timestamp        = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    }
    $obj | ConvertTo-Json -Depth 4 | Set-Content -Path $StatusPath -Encoding UTF8
}

function Get-Sha256Hex {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($FilePath)
        try {
            $bytes = $sha.ComputeHash($fs)
            return ([System.BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant())
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Test-CompatiblePython {
    param([string]$Candidate)
    if (-not $Candidate -or -not (Test-Path $Candidate)) { return $false }
    try {
        $probe = & $Candidate -c "import sys, struct, venv; ok = (sys.version_info >= (3, 12) and struct.calcsize('P') * 8 == 64); print('OK' if ok else 'BAD')" 2>$null
        return ($LASTEXITCODE -eq 0 -and ($probe -join "").Trim() -eq "OK")
    } catch {
        return $false
    }
}

function Resolve-PythonRuntime {
    if ($PythonExe) {
        if (Test-CompatiblePython $PythonExe) {
            Write-Log "Using explicit Python interpreter: $PythonExe"
            return $PythonExe
        }
        throw "Explicit Python interpreter is missing or incompatible (requires Python 3.12+ 64-bit with venv): $PythonExe"
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    $privatePy = Join-Path $InstallDir "runtime\python\python.exe"
    if (Test-Path $privatePy) { $candidates.Add($privatePy) }

    # Check py launcher for 3.13 / 3.12 x64
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        foreach ($verFlag in @("-3.13-64", "-3.12-64", "-3")) {
            try {
                $found = & $pyLauncher.Source $verFlag -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $found) {
                    $candidates.Add(($found -join "").Trim())
                }
            } catch {}
        }
    }

    foreach ($cmdName in @("python", "python3")) {
        $c = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($c -and $c.Source -and ($c.Source -notmatch "WindowsApps\\python")) {
            $candidates.Add($c.Source)
        }
    }

    $localApp = [System.Environment]::GetFolderPath("LocalApplicationData")
    foreach ($dirName in @("Python313", "Python312", "Python314")) {
        $p = Join-Path $localApp "Programs\Python\$dirName\python.exe"
        if (Test-Path $p) { $candidates.Add($p) }
    }

    $seen = @{}
    foreach ($cand in $candidates) {
        if (-not $cand) { continue }
        $key = $cand.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if (Test-CompatiblePython $cand) {
            Write-Log "Detected compatible Python 3.12+ x64 runtime: $cand"
            return $cand
        }
    }

    if ($SkipNetworkPythonDownload) {
        throw "No compatible Python 3.12+ 64-bit runtime found and network bootstrap is disabled."
    }

    # Clean-machine fallback: download & verify official Python 3.12.10 x64 installer into private {app}\runtime\python
    $pyUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe"
    $pyExpectedSha = "67b5635e80ea51072b87941312d00ec8927c4db9ba18938f7ad2d27b328b95fb"
    $runtimeRoot = Join-Path $InstallDir "runtime\python"
    $dlDir = Join-Path $InstallDir "runtime\downloads"
    New-Item -ItemType Directory -Force -Path $dlDir | Out-Null
    $installerExe = Join-Path $dlDir "python-3.12.10-amd64.exe"

    Write-Log "No compatible Python 3.12+ x64 found; downloading official Python 3.12.10 x64 runtime..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $pyUrl -OutFile $installerExe -UseBasicParsing
    $actualSha = (Get-Sha256Hex -FilePath $installerExe)
    if ($actualSha -ne $pyExpectedSha) {
        Remove-Item -Force -ErrorAction SilentlyContinue $installerExe
        throw "Official Python 3.12.10 installer SHA-256 mismatch: expected $pyExpectedSha, got $actualSha"
    }
    Write-Log "Verified official Python 3.12.10 x64 SHA-256: $actualSha"

    $args = @(
        "/quiet",
        "InstallAllUsers=0",
        "TargetDir=$runtimeRoot",
        "Include_launcher=0",
        "Include_test=0",
        "Include_doc=0",
        "Include_tcltk=0",
        "PrependPath=0",
        "Shortcuts=0",
        "SimpleInstall=1"
    )
    $proc = Start-Process -FilePath $installerExe -ArgumentList $args -Wait -PassThru
    Remove-Item -Force -ErrorAction SilentlyContinue $installerExe
    if ($proc.ExitCode -ne 0) {
        throw "Private Python 3.12.10 runtime installation failed with exit code $($proc.ExitCode)"
    }
    $installedPy = Join-Path $runtimeRoot "python.exe"
    if (-not (Test-CompatiblePython $installedPy)) {
        throw "Private Python 3.12.10 runtime installed at $installedPy failed compatibility probe."
    }
    Write-Log "Provisioned private Python 3.12.10 x64 runtime at $installedPy"
    return $installedPy
}

$venvDir = Join-Path $InstallDir ".venv"
$stagingDir = Join-Path $InstallDir ".venv_staging"
$backupDir = Join-Path $InstallDir ".venv_backup"
$pythonUsed = ""

try {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Write-Log "Starting UTAVO v$ExpectedVersion backend provisioning in $InstallDir"

    if (-not (Test-Path $WheelPath)) {
        throw "Bundled UTAVO wheel not found: $WheelPath"
    }
    $actualWheelSha = (Get-Sha256Hex -FilePath $WheelPath)
    Write-Log "Bundled wheel SHA-256: $actualWheelSha"

    # Fail-closed SHA-256 verification: missing, empty, malformed, or mismatched manifests MUST abort
    if ([string]::IsNullOrWhiteSpace($Sha256File)) {
        throw "Bundled wheel SHA-256 manifest path is required (fail-closed verification)."
    }
    if (-not (Test-Path -LiteralPath $Sha256File -PathType Leaf)) {
        throw "Bundled wheel SHA-256 manifest not found: $Sha256File"
    }
    $rawShaContent = Get-Content -LiteralPath $Sha256File -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($rawShaContent)) {
        throw "Bundled wheel SHA-256 manifest is empty or malformed: $Sha256File"
    }
    $shaTokens = $rawShaContent.Trim() -split "\s+"
    $expectedWheelSha = $shaTokens[0].ToLowerInvariant()
    if ($expectedWheelSha -notmatch "^[0-9a-f]{64}$") {
        throw "Bundled wheel SHA-256 manifest is malformed (expected 64-character hex digest): $Sha256File"
    }
    if ($actualWheelSha -ne $expectedWheelSha) {
        throw "Bundled wheel SHA-256 verification failed: expected $expectedWheelSha, got $actualWheelSha"
    }
    Write-Log "Bundled wheel SHA-256 matches manifest (fail-closed verified)."

    $pythonUsed = Resolve-PythonRuntime

    # Clean any stale staging environment
    if (Test-Path $stagingDir) {
        Remove-Item -Recurse -Force $stagingDir
    }

    Write-Log "Creating staging virtual environment: $stagingDir"
    & $pythonUsed -m venv $stagingDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create staging .venv (exit code $LASTEXITCODE)" }

    $stagingPy = Join-Path $stagingDir "Scripts\python.exe"
    $stagingUtavo = Join-Path $stagingDir "Scripts\utavo.exe"
    if (-not (Test-Path $stagingPy)) { throw "Staging python.exe missing after venv creation" }

    Write-Log "Installing exact bundled UTAVO wheel with [dogfood] dependencies..."
    & $stagingPy -m pip install --disable-pip-version-check --no-warn-script-location --upgrade "${WheelPath}[dogfood]"
    if ($LASTEXITCODE -ne 0) { throw "pip install of UTAVO [dogfood] failed with exit code $LASTEXITCODE" }

    if (-not (Test-Path $stagingUtavo)) {
        throw "utavo.exe console entrypoint missing in staging environment"
    }

    $verOut = (& $stagingUtavo --version | Out-String).Trim()
    Write-Log "Staging CLI version probe: $verOut"
    if ($verOut -notmatch [regex]::Escape($ExpectedVersion)) {
        throw "Installed UTAVO CLI version '$verOut' does not match expected '$ExpectedVersion'"
    }

    # Transactional swap with rollback
    if (Test-Path $backupDir) {
        Remove-Item -Recurse -Force $backupDir
    }
    $hadExistingVenv = Test-Path $venvDir
    try {
        if ($hadExistingVenv) {
            Write-Log "Backing up existing .venv to .venv_backup"
            Move-Item -Path $venvDir -Destination $backupDir
        }
        Write-Log "Promoting .venv_staging -> .venv"
        Move-Item -Path $stagingDir -Destination $venvDir

        # Re-create final venv launcher cleanly? No: scripts inside .venv_staging have staging path in shebang!
        # CRITICAL FIX: pip embeds the absolute venv path into console_script .exe launchers at install time!
        # Therefore we create a clean launcher wrapper utavo.cmd AND reinstall console script or run --force-reinstall --no-deps inside final .venv!
        $finalPy = Join-Path $venvDir "Scripts\python.exe"
        Write-Log "Re-binding console script launcher to final .venv path..."
        & $finalPy -m pip install --disable-pip-version-check --no-warn-script-location --no-deps --force-reinstall $WheelPath
        if ($LASTEXITCODE -ne 0) { throw "Failed to re-bind utavo.exe launcher in final .venv" }

        $finalUtavo = Join-Path $venvDir "Scripts\utavo.exe"
        $siblingUtavo = Join-Path $InstallDir "utavo.exe"
        Copy-Item -Path $finalUtavo -Destination $siblingUtavo -Force

        $cmdContent = "@echo off`r`n`"%~dp0.venv\Scripts\utavo.exe`" %*`r`n"
        Set-Content -Path (Join-Path $InstallDir "utavo.cmd") -Value $cmdContent -Encoding ASCII

        # Post-swap empirical verification of sibling utavo.exe
        $finalVer = (& $siblingUtavo --version | Out-String).Trim()
        Write-Log "Final sibling utavo.exe --version: $finalVer"
        if ($finalVer -notmatch [regex]::Escape($ExpectedVersion)) {
            throw "Final sibling utavo.exe version mismatch: $finalVer"
        }
        $capsRaw = (& $siblingUtavo dogfood capabilities --json | Out-String)
        $capsObj = $capsRaw | ConvertFrom-Json
        $deskProv = $capsObj.providers | Where-Object { $_.provider -eq "desktop" } | Select-Object -First 1
        if (-not $deskProv -or $deskProv.details.visual_observation_available -ne $true) {
            throw "Dogfood visual observation capability not available after install: $capsRaw"
        }
        Write-Log "Verified Dogfood visual_observation_available=true"

        if (Test-Path $backupDir) {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $backupDir
        }
    } catch {
        Write-Log "ERROR during transactional swap: $($_.Exception.Message)"
        if (Test-Path $backupDir) {
            Write-Log "Rolling back .venv_backup -> .venv"
            if (Test-Path $venvDir) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $venvDir }
            Move-Item -Path $backupDir -Destination $venvDir -ErrorAction SilentlyContinue
        }
        throw
    }

    Write-Status -Status "ok" -Detail "Provisioned app-owned .venv with UTAVO v$ExpectedVersion [dogfood] and sibling utavo.exe" -PythonUsed $pythonUsed
    Write-Log "UTAVO v$ExpectedVersion backend provisioning COMPLETED SUCCESSFULLY."
    exit 0
} catch {
    $errMsg = $_.Exception.Message
    Write-Log "FATAL: $errMsg"
    if (Test-Path $stagingDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $stagingDir
    }
    Write-Status -Status "failed" -Detail $errMsg -PythonUsed $pythonUsed
    exit 1
}
