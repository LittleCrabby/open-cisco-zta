# Post-install verification for the open-cisco-zta Windows service.
#
# Read-only. Exit code 0 = every critical check passed; 1 = at least one FAIL.
# WARN items are reported but do not change the exit code.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File verify.ps1 `
#       [-InstallDir ...] [-ConfigDir ...] [-KeysDir ...] [-ProxyPort 1080]

[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\open-cisco-zta',
    [string]$ServiceName = 'ZTNA-Client',
    [string]$ConfigDir = 'C:\ProgramData\open-cisco-zta\config',
    [string]$KeysDir = 'C:\ProgramData\open-cisco-zta\keys',
    [int]$ProxyPort = 1080,
    [int]$LogTailLines = 800
)

$ErrorActionPreference = 'Continue'

$script:pass = 0
$script:fail = 0
$script:warn = 0

function OK([string]$Message)   { Write-Host "[OK]   $Message" -ForegroundColor Green;  $script:pass++ }
function BAD([string]$Message)  { Write-Host "[FAIL] $Message" -ForegroundColor Red;    $script:fail++ }
function WARN([string]$Message) { Write-Host "[WARN] $Message" -ForegroundColor Yellow; $script:warn++ }
function INFO([string]$Message) { Write-Host "[INFO] $Message" -ForegroundColor Cyan }

$exe = Join-Path $InstallDir 'open-cisco-zta.exe'
$nssm = Join-Path $InstallDir 'nssm.exe'
$logDir = Join-Path $InstallDir 'logs'
$logFile = Join-Path $logDir 'service.log'

function Get-NssmValue([string]$Key, [string[]]$Extra = @()) {
    $arguments = @('get', $ServiceName, $Key) + $Extra
    # A native command's stderr must not become a terminating error here; see
    # install.ps1 for the same pattern. `nssm get` on an unset key writes its
    # complaint to stderr while still returning a usable (empty) value.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = (& $nssm @arguments 2>&1 | Out-String)
    } finally {
        $ErrorActionPreference = $previous
    }
    return ($raw -replace "`0", '').Trim()
}

# Returns the SID strings present in the DACL, or $null when the path is absent.
function Get-AclSids([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    } catch {
        return $null
    }
    $sids = New-Object System.Collections.Generic.HashSet[string]
    foreach ($ace in $acl.Access) {
        try {
            $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            $sid = $ace.IdentityReference.Value
        }
        [void]$sids.Add($sid)
    }
    return $sids
}

Write-Host '=== 1. ELEVATION ==='
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) { OK 'running elevated' } else { BAD 'not elevated - ACL, registry and process checks are unreliable' }

Write-Host ''
Write-Host '=== 2. INSTALL FILES AND BUILD PROVENANCE ==='
foreach ($file in @($exe, $nssm, (Join-Path $InstallDir 'SHA256SUMS.txt'))) {
    if (Test-Path -LiteralPath $file) { OK "file exists: $file" } else { BAD "file missing: $file" }
}

if ((Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath (Join-Path $InstallDir 'SHA256SUMS.txt'))) {
    $actualHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToUpperInvariant()
    $actualSize = (Get-Item -LiteralPath $exe).Length
    $buildInfoPath = Join-Path $InstallDir 'BUILD-INFO.json'
    if (Test-Path -LiteralPath $buildInfoPath) {
        try {
            $buildInfo = Get-Content -LiteralPath $buildInfoPath -Raw | ConvertFrom-Json
            $infoHash = $null
            $infoSize = $null
            if ($buildInfo.PSObject.Properties['binary']) {
                if ($buildInfo.binary.PSObject.Properties['sha256']) { $infoHash = ([string]$buildInfo.binary.sha256).ToUpperInvariant() }
                if ($buildInfo.binary.PSObject.Properties['size']) { $infoSize = [int64]$buildInfo.binary.size }
            }
            if ($infoHash -eq $actualHash -and ($null -eq $infoSize -or $infoSize -eq $actualSize)) {
                OK "exe hash matches BUILD-INFO.json ($actualHash)"
            } else {
                BAD "exe does not match BUILD-INFO.json (actual $actualHash/$actualSize, info $infoHash/$infoSize)"
            }
        } catch {
            BAD "cannot parse BUILD-INFO.json: $($_.Exception.Message)"
        }
    }

    $sumLines = @(Get-Content -LiteralPath (Join-Path $InstallDir 'SHA256SUMS.txt') | Where-Object { $_.Trim() -ne '' })
    if ($sumLines.Count -gt 0) {
        $sumHash = (($sumLines[0].Trim() -split '\s+')[0]).ToUpperInvariant()
        $exeSumLine = @($sumLines | Where-Object { $_ -match '(?i)open-cisco-zta\.exe' } | Select-Object -First 1)
        if ($exeSumLine.Count -gt 0) { $sumHash = (($exeSumLine[0].Trim() -split '\s+')[0]).ToUpperInvariant() }
        if ($sumHash -eq $actualHash) { OK 'exe hash matches SHA256SUMS.txt' }
        else { BAD "exe does not match SHA256SUMS.txt (actual $actualHash, sums $sumHash)" }
    } else {
        BAD 'SHA256SUMS.txt is empty'
    }
}

Write-Host ''
Write-Host '=== 3. SERVICE IMAGEPATH (QUOTING) ==='
$expectedImagePath = '"' + (Join-Path $InstallDir 'nssm.exe') + '"'
try {
    $imagePath = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -ErrorAction Stop).ImagePath
} catch {
    $imagePath = $null
}
if ($null -eq $imagePath) {
    BAD "service $ServiceName registry key/ImagePath not found"
} elseif ($imagePath -eq $expectedImagePath) {
    OK "ImagePath is quoted: $imagePath"
} else {
    BAD "ImagePath is not the expected quoted path. Expected [$expectedImagePath], got [$imagePath]"
}

Write-Host ''
Write-Host '=== 4. NSSM CONFIGURATION ==='
if (Test-Path -LiteralPath $nssm) {
    $checks = @(
        @{ Key = 'Application';      Extra = @();          Expected = $exe },
        @{ Key = 'AppDirectory';     Extra = @();          Expected = $InstallDir },
        @{ Key = 'AppParameters';    Extra = @();          Expected = ('-c "' + $ConfigDir + '" run --proxy-only --force') },
        @{ Key = 'AppStdout';        Extra = @();          Expected = $logFile },
        @{ Key = 'AppStderr';        Extra = @();          Expected = $logFile },
        @{ Key = 'AppRotateFiles';   Extra = @();          Expected = '1' },
        @{ Key = 'AppRotateOnline';  Extra = @();          Expected = '1' },
        @{ Key = 'AppRotateBytes';   Extra = @();          Expected = '10485760' },
        @{ Key = 'AppExit';          Extra = @('Default'); Expected = 'Restart' },
        @{ Key = 'AppRestartDelay';  Extra = @();          Expected = '5000' },
        @{ Key = 'Start';            Extra = @();          Expected = 'SERVICE_AUTO_START' }
    )
    foreach ($check in $checks) {
        $actual = Get-NssmValue $check.Key $check.Extra
        $label = $check.Key
        if ($check.Extra.Count -gt 0) { $label += ' ' + ($check.Extra -join ' ') }
        if ($actual -eq $check.Expected) {
            OK "NSSM $label = $actual"
        } else {
            BAD "NSSM $label mismatch: expected [$($check.Expected)], got [$actual]"
        }
    }
} else {
    BAD "nssm.exe missing; cannot read service parameters: $nssm"
}

Write-Host ''
Write-Host '=== 5. SERVICE STATE AND PROCESS ==='
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) {
    BAD "service $ServiceName is not installed"
} elseif ($svc.Status.ToString() -ne 'Running') {
    BAD "service $ServiceName is $($svc.Status)"
} else {
    OK "service $ServiceName is Running"
}
if ($svc -and $svc.StartType -ne 'Automatic') {
    BAD "service start type is $($svc.StartType), expected Automatic"
} elseif ($svc) {
    OK 'service start type is Automatic'
}

$processes = @(Get-CimInstance Win32_Process -Filter "Name='open-cisco-zta.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.Equals($exe, [StringComparison]::OrdinalIgnoreCase) })
if ($processes.Count -gt 0) {
    OK "client process runs from $exe (PID $((@($processes | ForEach-Object { $_.ProcessId })) -join ', '))"
} else {
    BAD "no open-cisco-zta.exe process running from $exe"
}

Write-Host ''
Write-Host "=== 6. PORT 127.0.0.1:$ProxyPort ==="
$listen = @(Get-NetTCPConnection -LocalPort $ProxyPort -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -eq '127.0.0.1' })
if ($listen.Count -eq 0) {
    BAD "nothing is listening on 127.0.0.1:$ProxyPort"
} else {
    OK "listening on 127.0.0.1:$ProxyPort"
    if ($processes.Count -gt 0) {
        $pids = @($processes | ForEach-Object { [int]$_.ProcessId })
        $owned = @($listen | Where-Object { $pids -contains [int]$_.OwningProcess })
        if ($owned.Count -gt 0) { OK 'listening socket is owned by the installed client process' }
        else { BAD "listener PID(s) $((@($listen | ForEach-Object { $_.OwningProcess })) -join ', ') do not match the installed client" }
    }
}

Write-Host ''
Write-Host '=== 7. ACLS ==='
$expectedSids = @('S-1-5-18', 'S-1-5-32-544')
foreach ($path in @($InstallDir, $logDir, $ConfigDir, $KeysDir)) {
    $sids = Get-AclSids $path
    if ($null -eq $sids) {
        BAD "ACL target missing or unreadable: $path"
        continue
    }
    $unexpected = @($sids | Where-Object { $expectedSids -notcontains $_ })
    $missing = @($expectedSids | Where-Object { -not $sids.Contains($_) })
    if ($unexpected.Count -eq 0 -and $missing.Count -eq 0) {
        OK "ACL $path = SYSTEM + Administrators only"
    } else {
        $detail = @()
        if ($unexpected.Count -gt 0) { $detail += ('unexpected: ' + ($unexpected -join ', ')) }
        if ($missing.Count -gt 0) { $detail += ('missing: ' + ($missing -join ', ')) }
        BAD "ACL $path is not restricted ($($detail -join '; '))"
    }
}

Write-Host ''
Write-Host '=== 8. LOG TAIL ==='
if (-not (Test-Path -LiteralPath $logFile)) {
    BAD "service log missing: $logFile"
} else {
    $tail = @(Get-Content -LiteralPath $logFile -Tail $LogTailLines -ErrorAction SilentlyContinue)
    $patterns = '(?i)access is denied|os error 5|the system cannot find the path specified|error_path_not_found|panicked at|thread .* panicked'
    $hits = @($tail | Select-String -Pattern $patterns)
    if ($hits.Count -eq 0) {
        OK "no access-denied / path-error / panic lines in the last $LogTailLines log lines"
    } else {
        $last = $hits[$hits.Count - 1].Line
        if ($last.Length -gt 160) { $last = $last.Substring(0, 160) }
        BAD "$($hits.Count) suspicious log line(s); last: $last"
    }
}

Write-Host ''
Write-Host '=== 9. ENROLLMENT ==='
$enroll = Join-Path $ConfigDir 'enrollment.json'
if (Test-Path -LiteralPath $enroll) { OK "enrollment.json present: $enroll" }
else { BAD "enrollment.json missing: $enroll" }

Write-Host ''
Write-Host "=== SUMMARY: $($script:pass) OK, $($script:fail) FAIL, $($script:warn) WARN ==="
if ($script:fail -gt 0) {
    Write-Host 'NOT READY - fix the FAIL items above.' -ForegroundColor Red
    exit 1
}
Write-Host 'READY' -ForegroundColor Green
exit 0
