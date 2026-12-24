# Unified installer for the open-cisco-zta Windows service.
#
# Design rules:
#   * Validate everything read-only before changing anything.
#   * Never start SSO, never enroll, never mint identity material.
#   * Any failure stops the script; there is no automatic rollback and no
#     forced service start.
#   * The service is managed through NSSM; the SCM ImagePath is written with
#     cmd.exe /d /c sc.exe config so the embedded quotes survive.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File install.ps1 `
#       -PayloadDir C:\build\dist\open-cisco-zta-0.2.4-win-r1-<stamp> `
#       [-InstallDir ...] [-ConfigDir ...] [-KeysDir ...] [-PostureMode tpm|off] `
#       [-ProxyPort 1080] [-Force] [-WhatIf]
#
# -WhatIf is the standard PowerShell common parameter: every mutating step is
# printed instead of executed.

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$InstallDir = 'C:\Program Files\open-cisco-zta',
    [string]$ServiceName = 'ZTNA-Client',
    [string]$ConfigDir = 'C:\ProgramData\open-cisco-zta\config',
    [string]$KeysDir = 'C:\ProgramData\open-cisco-zta\keys',
    [string]$PayloadDir = $PSScriptRoot,
    [ValidateSet('tpm', 'off')]
    [string]$PostureMode = 'tpm',
    [int]$ProxyPort = 1080,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw $Message
}

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Fail 'This installer must run from an elevated (Administrator) PowerShell.'
    }
}

function Assert-SafePath([string]$Path, [string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Path)) { Fail "$Name is empty." }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\') { Fail "$Name must be an absolute local path: $Path" }
    if ($full -match '^[A-Za-z]:$') { Fail "$Name must not be a drive root: $full" }
    if ($full -match '\\\.\.?(\\|$)') { Fail "$Name must not contain a relative segment: $full" }
    $parts = @($full -split '\\' | Where-Object { $_ -ne '' })
    if ($parts.Count -lt 3) { Fail "$Name must be at least two levels below the drive root: $full" }

    $blocked = @(
        $env:SystemRoot,
        (Join-Path $env:SystemRoot 'System32'),
        ('C:' + [char]92 + 'tmp'),
        ('C:' + [char]92 + 'Temp'),
        ('C:' + [char]92 + 'Users')
    )
    foreach ($b in $blocked) {
        if ([string]::IsNullOrWhiteSpace($b)) { continue }
        $b = $b.TrimEnd('\')
        if ($full -eq $b -or $full.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase)) {
            Fail "$Name resolves to a blocked location: $full"
        }
    }
    return $full
}

function Test-PathOverlap([string]$A, [string]$B) {
    $a = $A.TrimEnd('\')
    $b = $B.TrimEnd('\')
    return ($a -eq $b) -or
        $a.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $b.StartsWith($a + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-Checked([string]$Exe, [string[]]$Arguments, [string]$Label) {
    # `2>&1` under `$ErrorActionPreference = 'Stop'` turns every native stderr
    # line into a NativeCommandError record, and PowerShell treats the first one
    # as a terminating error. nssm writes its ordinary progress text
    # ("ZTNA-Client: STOP: ") to stderr, so the previous form aborted the
    # install at the very first service operation — before any file changed —
    # and reported a failure that had not happened. Merge the streams with the
    # preference relaxed for exactly this call, then judge the outcome solely by
    # the exit code, which is what the label and the caller already reason about.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = (& $Exe @Arguments 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        Fail ("$Label failed with exit code $code. Output: " + $output.Trim())
    }
    return $output
}

# Get-FileHash honours the common -WhatIf parameter and returns nothing under a
# dry run, which used to crash the preflight. Hash through .NET instead so
# `-WhatIf` stays read-only and still validates the payload.
function Get-Sha256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            $bytes = $sha.ComputeHash($stream)
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-NssmValue([string]$NssmExe, [string]$Key) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = (& $NssmExe get $ServiceName $Key 2>&1 | Out-String)
    } finally {
        $ErrorActionPreference = $previous
    }
    return ($raw -replace "`0", '').Trim()
}

# Give the target tree a DACL with only SYSTEM and the local Administrators
# group. The directory ACL is applied first; every child is then reset
# individually to avoid the /T empty-DACL issue seen on this Windows build.
function Set-StrictAclTree([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { Fail "ACL target missing: $Path" }
    Invoke-Checked 'icacls.exe' @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') "icacls $Path" | Out-Null

    $dirs = @(Get-ChildItem -LiteralPath $Path -Recurse -Directory -Force -ErrorAction SilentlyContinue)
    foreach ($d in $dirs) {
        Invoke-Checked 'icacls.exe' @($d.FullName, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') "icacls $($d.FullName)" | Out-Null
    }

    $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
    foreach ($f in $files) {
        Invoke-Checked 'icacls.exe' @($f.FullName, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F') "icacls $($f.FullName)" | Out-Null
    }
}

function Wait-ServiceStatus([string]$Name, [string]$Status, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if (-not $svc) { return $false }
        if ($svc.Status.ToString() -eq $Status) { return $true }
        Start-Sleep -Seconds 1
    }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    return ($svc -and $svc.Status.ToString() -eq $Status)
}

# ---------------------------------------------------------------------------
# 1. Read-only validation
# ---------------------------------------------------------------------------

Assert-Admin

$InstallDir = Assert-SafePath $InstallDir 'InstallDir'
$ConfigDir = Assert-SafePath $ConfigDir 'ConfigDir'
$KeysDir = Assert-SafePath $KeysDir 'KeysDir'

if (Test-PathOverlap $InstallDir $ConfigDir) { Fail 'InstallDir and ConfigDir must not overlap.' }
if (Test-PathOverlap $InstallDir $KeysDir) { Fail 'InstallDir and KeysDir must not overlap.' }
if (Test-PathOverlap $ConfigDir $KeysDir) { Fail 'ConfigDir and KeysDir must not overlap.' }

if ([string]::IsNullOrWhiteSpace($ServiceName)) { Fail 'ServiceName is empty.' }
if ($ServiceName -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') {
    Fail "ServiceName contains unsupported characters: $ServiceName"
}
if ($ProxyPort -lt 1 -or $ProxyPort -gt 65535) { Fail "ProxyPort out of range: $ProxyPort" }

if (-not (Test-Path -LiteralPath $PayloadDir)) { Fail "PayloadDir not found: $PayloadDir" }
$PayloadDir = [IO.Path]::GetFullPath($PayloadDir).TrimEnd('\')

$payloadExe = Join-Path $PayloadDir 'open-cisco-zta.exe'
$payloadNssm = Join-Path $PayloadDir 'nssm.exe'
$payloadInfo = Join-Path $PayloadDir 'BUILD-INFO.json'
$payloadSums = Join-Path $PayloadDir 'SHA256SUMS.txt'
foreach ($p in @($payloadExe, $payloadNssm, $payloadSums)) {
    if (-not (Test-Path -LiteralPath $p)) { Fail "Required payload file missing: $p" }
}

$actualHash = (Get-Sha256Hex $payloadExe).ToUpperInvariant()
$actualSize = (Get-Item -LiteralPath $payloadExe).Length

if (Test-Path -LiteralPath $payloadInfo) {
    try {
        $buildInfo = Get-Content -LiteralPath $payloadInfo -Raw | ConvertFrom-Json
    } catch {
        Fail "BUILD-INFO.json is not valid JSON: $($_.Exception.Message)"
    }
    if ($buildInfo.product -and $buildInfo.product -ne 'open-cisco-zta') {
        Fail "BUILD-INFO.json product mismatch: $($buildInfo.product)"
    }
    $infoHash = $null
    $infoSize = $null
    if ($buildInfo.PSObject.Properties['binary']) {
        $binInfo = $buildInfo.binary
        if ($binInfo.PSObject.Properties['sha256']) { $infoHash = [string]$binInfo.sha256 }
        if ($binInfo.PSObject.Properties['size']) { $infoSize = [int64]$binInfo.size }
    }
    if ([string]::IsNullOrWhiteSpace($infoHash)) { Fail 'BUILD-INFO.json has no binary.sha256.' }
    if ($infoHash.ToUpperInvariant() -ne $actualHash) {
        Fail "Binary SHA256 does not match BUILD-INFO.json (actual $actualHash, info $($infoHash.ToUpperInvariant()))."
    }
    if ($null -ne $infoSize -and $infoSize -ne $actualSize) {
        Fail "Binary size does not match BUILD-INFO.json (actual $actualSize, info $infoSize)."
    }
}

$sumLines = @(Get-Content -LiteralPath $payloadSums | Where-Object { $_.Trim() -ne '' })
if ($sumLines.Count -eq 0) { Fail "SHA256SUMS.txt is empty: $payloadSums" }
$sumHash = (($sumLines[0].Trim() -split '\s+')[0]).ToUpperInvariant()
$exeSumLine = @($sumLines | Where-Object { $_ -match '(?i)open-cisco-zta\.exe' } | Select-Object -First 1)
if ($exeSumLine.Count -gt 0) { $sumHash = (($exeSumLine[0].Trim() -split '\s+')[0]).ToUpperInvariant() }
if ($sumHash -ne $actualHash) {
    Fail "Binary SHA256 does not match SHA256SUMS.txt (actual $actualHash, sums $sumHash)."
}

$enroll = Join-Path $ConfigDir 'enrollment.json'
if (-not (Test-Path -LiteralPath $enroll)) {
    Fail "enrollment.json not found at $enroll. Enroll this machine first; this installer never starts SSO."
}
try {
    $enrollState = Get-Content -LiteralPath $enroll -Raw | ConvertFrom-Json
} catch {
    Fail "enrollment.json is not valid JSON: $($_.Exception.Message)"
}
# Two identity back ends are supported:
#   windows-store : official client / TPM, certificates live in the machine store
#   pem           : Rust `enroll`, certificates live next to enrollment.json
# A target machine that never installed the official client only has the PEM
# form, so the store check must not be unconditional.
$certSource = [string]$enrollState.cert_source
if ($certSource -eq 'windows-store') {
    $leaf = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like '*ztna:deviceid*' })
    if ($leaf.Count -eq 0) {
        Fail 'No ZTNA device leaf certificate found in LocalMachine\My. Restore or enroll identity first.'
    }
    $intermediate = @(Get-ChildItem Cert:\LocalMachine\CA -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like '*ZTNA Sub CA*' })
    if ($intermediate.Count -eq 0) {
        Fail 'No ZTNA intermediate CA found in LocalMachine\CA. Restore identity material first.'
    }
} else {
    $pemCert = Join-Path $ConfigDir 'client_cert.pem'
    $pemKey = Join-Path $ConfigDir 'client_key.pem'
    foreach ($p in @($pemCert, $pemKey)) {
        if (-not (Test-Path -LiteralPath $p)) {
            Fail "PEM identity file missing: $p. Run provision.ps1, or restore the identity material."
        }
    }
    $pemText = Get-Content -LiteralPath $pemCert -Raw
    $chainCount = [regex]::Matches($pemText, '-----BEGIN CERTIFICATE-----').Count
    if ($chainCount -eq 0) { Fail "No certificate found in $pemCert." }
    if ($chainCount -lt 2) {
        Write-Warning "client_cert.pem has only the leaf certificate; ConfigSync usually needs the issuing intermediate in the same PEM."
    }
    if ((Get-Content -LiteralPath $pemKey -Raw) -notmatch 'PRIVATE KEY') {
        Fail "client_key.pem does not look like a PEM private key: $pemKey"
    }
    Write-Host "Identity    : PEM ($chainCount certificate(s) in client_cert.pem)"
}

$existingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingService -and -not $Force) {
    Fail "Service $ServiceName already exists. Re-run with -Force to replace it."
}
if (Test-Path -LiteralPath $InstallDir) {
    $existingItems = @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)
    if ($existingItems.Count -gt 0 -and -not $Force) {
        Fail "InstallDir is not empty: $InstallDir. Re-run with -Force to replace it."
    }
}

$postureEnv = @()
if ($PostureMode -eq 'tpm') {
    $postureEnv += 'ZTA_POSTURE_SIGN_MODE=tpm'
    $postureEnv += 'ZTA_POSTURE_ATTRIBUTED_SYNTH=1'
    $postureEnv += 'ZTA_POSTURE_REGEN=1'
}
$posturePrivate = $null
$posturePublic = $null
if (Test-Path -LiteralPath $KeysDir) {
    $posturePrivate = Get-ChildItem -LiteralPath $KeysDir -Filter 'privatekey-zo-*' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($posturePrivate) {
        $pubName = $posturePrivate.Name -replace '^privatekey', 'publickey'
        $posturePublic = Get-Item -LiteralPath (Join-Path $KeysDir $pubName) -ErrorAction SilentlyContinue
        if (-not $posturePublic) {
            Fail "Posture private key $($posturePrivate.Name) has no matching public key in $KeysDir."
        }
        $postureEnv += "ZTA_POSTURE_PRIVKEY=$($posturePrivate.FullName)"
        $postureEnv += "ZTA_POSTURE_PUBKEY=$($posturePublic.FullName)"
    }
} else {
    Write-Warning "KeysDir does not exist yet: $KeysDir. Posture self-report will be skipped until keys are restored."
}

# The port must be free before the service starts. If a service is being
# replaced under -Force, it is stopped first, so the check is deferred.
if (-not $existingService) {
    $busy = Get-NetTCPConnection -LocalPort $ProxyPort -State Listen -ErrorAction SilentlyContinue
    if ($busy) {
        Fail "TCP port $ProxyPort is already listening. Refusing to install over another listener."
    }
}

# ---------------------------------------------------------------------------
# 2. Mutations (gated by -WhatIf / -Confirm)
# ---------------------------------------------------------------------------

$targetExe = Join-Path $InstallDir 'open-cisco-zta.exe'
$targetNssm = Join-Path $InstallDir 'nssm.exe'
$logDir = Join-Path $InstallDir 'logs'
$logFile = Join-Path $logDir 'service.log'

if ($existingService) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop and remove the existing service')) {
        $oldNssm = Join-Path $InstallDir 'nssm.exe'
        if (Test-Path -LiteralPath $oldNssm) {
            Invoke-Checked $oldNssm @('stop', $ServiceName) 'nssm stop' | Out-Null
        } else {
            Invoke-Checked 'sc.exe' @('stop', $ServiceName) 'sc stop' | Out-Null
        }
        if (-not (Wait-ServiceStatus $ServiceName 'Stopped' 30)) {
            Fail "Service $ServiceName did not stop; refusing to force it."
        }
        if (Test-Path -LiteralPath $oldNssm) {
            Invoke-Checked $oldNssm @('remove', $ServiceName, 'confirm') 'nssm remove' | Out-Null
        } else {
            Invoke-Checked 'sc.exe' @('delete', $ServiceName) 'sc delete' | Out-Null
        }
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline -and (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
            Start-Sleep -Seconds 1
        }
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            Fail "Service $ServiceName is still registered after removal."
        }
    }
}

if ($existingService -and $PSCmdlet.ShouldProcess($InstallDir, 'Remove the previous install directory')) {
    if (Test-Path -LiteralPath $InstallDir) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
    }
}

if ($PSCmdlet.ShouldProcess($InstallDir, 'Create install directory and copy payload')) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null

    Copy-Item -LiteralPath $payloadExe -Destination $targetExe -Force
    Copy-Item -LiteralPath $payloadNssm -Destination $targetNssm -Force
    if (Test-Path -LiteralPath $payloadInfo) {
        Copy-Item -LiteralPath $payloadInfo -Destination (Join-Path $InstallDir 'BUILD-INFO.json') -Force
    }
    Copy-Item -LiteralPath $payloadSums -Destination (Join-Path $InstallDir 'SHA256SUMS.txt') -Force

    foreach ($dll in @('libssl-3-x64.dll', 'libcrypto-3-x64.dll')) {
        $src = Join-Path $PayloadDir $dll
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $InstallDir $dll) -Force
        }
    }
    foreach ($extra in @('verify.ps1', 'uninstall.ps1')) {
        $src = Join-Path $PSScriptRoot $extra
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $InstallDir $extra) -Force
        }
    }
    if (-not (Test-Path -LiteralPath $logFile)) {
        New-Item -ItemType File -Path $logFile | Out-Null
    }
}

if ($PSCmdlet.ShouldProcess($InstallDir, 'Tighten ACLs (install, logs, config, keys)')) {
    Set-StrictAclTree $InstallDir
    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    New-Item -ItemType Directory -Force -Path $KeysDir | Out-Null
    Set-StrictAclTree $ConfigDir
    Set-StrictAclTree $KeysDir
}

if ($PSCmdlet.ShouldProcess($ServiceName, 'Configure NSSM service')) {
    Invoke-Checked $targetNssm @('install', $ServiceName, $targetExe) 'nssm install' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'Application', $targetExe) 'nssm set Application' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppDirectory', $InstallDir) 'nssm set AppDirectory' | Out-Null
    # NSSM joins AppParameters arguments and strips unescaped quotes, so the
    # quotes around a ConfigDir containing spaces must be backslash-escaped.
    $appParameters = '-c \"' + $ConfigDir + '\" run --proxy-only --force'
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppParameters', $appParameters) 'nssm set AppParameters' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'Description', 'Open Cisco ZTNA alternative client (SOCKS5h data plane, TPM mTLS identity)') 'nssm set Description' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'Start', 'SERVICE_AUTO_START') 'nssm set Start' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppStdout', $logFile) 'nssm set AppStdout' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppStderr', $logFile) 'nssm set AppStderr' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppRotateFiles', '1') 'nssm set AppRotateFiles' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppRotateOnline', '1') 'nssm set AppRotateOnline' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppRotateBytes', '10485760') 'nssm set AppRotateBytes' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppExit', 'Default', 'Restart') 'nssm set AppExit' | Out-Null
    Invoke-Checked $targetNssm @('set', $ServiceName, 'AppRestartDelay', '5000') 'nssm set AppRestartDelay' | Out-Null

    if ($postureEnv.Count -gt 0) {
        Invoke-Checked $targetNssm (@('set', $ServiceName, 'AppEnvironmentExtra') + $postureEnv) 'nssm set AppEnvironmentExtra' | Out-Null
    } else {
        Invoke-Checked $targetNssm @('reset', $ServiceName, 'AppEnvironmentExtra') 'nssm reset AppEnvironmentExtra' | Out-Null
    }

    # Quoted ImagePath. cmd.exe is required: passing this through PowerShell's
    # native argument binder drops the embedded quotes.
    $quotedNssm = '"' + $targetNssm + '"'
    $binPathArg = $quotedNssm -replace '"', '\"'
    $scCommand = 'sc.exe config "' + $ServiceName + '" binPath= "' + $binPathArg + '"'
    Invoke-Checked 'cmd.exe' @('/d', '/c', $scCommand) 'sc.exe config binPath' | Out-Null

    $writtenPath = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -ErrorAction Stop).ImagePath
    if ($writtenPath -ne $quotedNssm) {
        Fail "ImagePath quoting mismatch. Expected [$quotedNssm], got [$writtenPath]."
    }
    if ((Get-NssmValue $targetNssm 'Application') -ne $targetExe) {
        Fail 'NSSM Application does not point at the installed binary.'
    }
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Start service and wait for 127.0.0.1:$ProxyPort")) {
    Start-Service -Name $ServiceName -ErrorAction Stop
    if (-not (Wait-ServiceStatus $ServiceName 'Running' 30)) {
        Fail "Service $ServiceName did not reach Running. Inspect $logFile; no forced start was attempted."
    }

    $deadline = (Get-Date).AddSeconds(30)
    $listen = $null
    while ((Get-Date) -lt $deadline) {
        $listen = Get-NetTCPConnection -LocalPort $ProxyPort -State Listen -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -eq '127.0.0.1' } | Select-Object -First 1
        if ($listen) { break }
        Start-Sleep -Seconds 1
    }
    if (-not $listen) {
        Fail "Service is Running but 127.0.0.1:$ProxyPort is not listening. Inspect $logFile."
    }
}

# ---------------------------------------------------------------------------
# 3. Summary
# ---------------------------------------------------------------------------

if ($WhatIfPreference) {
    Write-Host ''
    Write-Host 'WHATIF COMPLETE - no files, ACLs, services or processes were changed.'
} else {
    Write-Host ''
    Write-Host 'INSTALL OK'
}
Write-Host "Service      : $ServiceName"
Write-Host "InstallDir   : $InstallDir"
Write-Host "ConfigDir    : $ConfigDir"
Write-Host "KeysDir      : $KeysDir"
Write-Host "Proxy port   : $ProxyPort"
Write-Host "PostureMode  : $PostureMode"
Write-Host "Binary SHA256: $actualHash"
