# Unified uninstaller for the open-cisco-zta Windows service.
#
# Default behaviour:
#   * stop and remove the service
#   * remove the install directory (including logs)
#   * KEEP ConfigDir, KeysDir, enrollment.json and certificates
#
# -RemoveFiles    also removes ConfigDir (config, tokens, enrollment copy).
# -PurgeIdentity  also removes KeysDir, ConfigDir, and the ZTNA leaf /
#                 intermediate certificates from the LocalMachine stores.
#                 Requires typing PURGE (second confirmation); it never
#                 deletes raw TPM PCPKEY blobs.
#
# -WhatIf prints every mutating step without executing it.

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$InstallDir = 'C:\Program Files\open-cisco-zta',
    [string]$ServiceName = 'ZTNA-Client',
    [string]$ConfigDir = 'C:\ProgramData\open-cisco-zta\config',
    [string]$KeysDir = 'C:\ProgramData\open-cisco-zta\keys',
    [switch]$RemoveFiles,
    [switch]$PurgeIdentity
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw $Message
}

function Assert-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Fail 'This uninstaller must run from an elevated (Administrator) PowerShell.'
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
    # See install.ps1: `2>&1` under `$ErrorActionPreference = 'Stop'` promotes a
    # native command's ordinary stderr text into a terminating
    # NativeCommandError. nssm writes normal progress there, so an uninstall
    # would abort part-way through tearing the service down.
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

Assert-Admin

$InstallDir = Assert-SafePath $InstallDir 'InstallDir'
$ConfigDir = Assert-SafePath $ConfigDir 'ConfigDir'
$KeysDir = Assert-SafePath $KeysDir 'KeysDir'

if (Test-PathOverlap $InstallDir $ConfigDir) { Fail 'InstallDir and ConfigDir must not overlap.' }
if (Test-PathOverlap $InstallDir $KeysDir) { Fail 'InstallDir and KeysDir must not overlap.' }
if ($RemoveFiles -and (Test-PathOverlap $ConfigDir $KeysDir)) {
    Fail 'ConfigDir and KeysDir must not overlap when -RemoveFiles is used.'
}

# The destructive identity purge is confirmed before anything is changed.
if ($PurgeIdentity -and -not $WhatIfPreference) {
    Write-Host 'PurgeIdentity will permanently remove:'
    Write-Host "  - $KeysDir"
    Write-Host "  - $ConfigDir"
    Write-Host '  - ZTNA leaf and intermediate certificates from LocalMachine stores'
    $answer = Read-Host 'Type PURGE to continue'
    if ($answer -cne 'PURGE') {
        Fail 'Purge not confirmed. Nothing was changed.'
    }
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop service')) {
        if ((Get-Service -Name $ServiceName).Status.ToString() -ne 'Stopped') {
            $nssm = Join-Path $InstallDir 'nssm.exe'
            if (Test-Path -LiteralPath $nssm) {
                Invoke-Checked $nssm @('stop', $ServiceName) 'nssm stop' | Out-Null
            } else {
                Invoke-Checked 'sc.exe' @('stop', $ServiceName) 'sc stop' | Out-Null
            }
            $deadline = (Get-Date).AddSeconds(30)
            while ((Get-Date) -lt $deadline) {
                $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                if (-not $current -or $current.Status.ToString() -eq 'Stopped') { break }
                Start-Sleep -Seconds 1
            }
            $current = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if ($current -and $current.Status.ToString() -ne 'Stopped') {
                Fail "Service $ServiceName did not stop. Refusing to force-kill it."
            }
        }
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, 'Remove service registration')) {
        $nssm = Join-Path $InstallDir 'nssm.exe'
        if (Test-Path -LiteralPath $nssm) {
            Invoke-Checked $nssm @('remove', $ServiceName, 'confirm') 'nssm remove' | Out-Null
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
} else {
    Write-Host "Service $ServiceName is not installed."
}

if (Test-Path -LiteralPath $InstallDir) {
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Remove install directory')) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
    }
} else {
    Write-Host "InstallDir does not exist: $InstallDir"
}

if ($RemoveFiles) {
    if (Test-Path -LiteralPath $ConfigDir) {
        if ($PSCmdlet.ShouldProcess($ConfigDir, 'Remove ConfigDir (-RemoveFiles)')) {
            Remove-Item -LiteralPath $ConfigDir -Recurse -Force
        }
    }
}

if ($PurgeIdentity) {
    if (Test-Path -LiteralPath $KeysDir) {
        if ($PSCmdlet.ShouldProcess($KeysDir, 'Remove KeysDir (-PurgeIdentity)')) {
            Remove-Item -LiteralPath $KeysDir -Recurse -Force
        }
    }

    if (Test-Path -LiteralPath $ConfigDir) {
        if ($PSCmdlet.ShouldProcess($ConfigDir, 'Remove ConfigDir (-PurgeIdentity)')) {
            Remove-Item -LiteralPath $ConfigDir -Recurse -Force
        }
    }

    $leafs = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like '*ztna:deviceid*' })
    foreach ($cert in $leafs) {
        $thumb = $cert.Thumbprint
        if ($PSCmdlet.ShouldProcess("LocalMachine\My\$thumb", 'Remove ZTNA leaf certificate')) {
            Remove-Item -LiteralPath "Cert:\LocalMachine\My\$thumb" -Force
        }
    }

    $intermediates = @(Get-ChildItem Cert:\LocalMachine\CA -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like '*ZTNA Sub CA*' })
    foreach ($cert in $intermediates) {
        $thumb = $cert.Thumbprint
        if ($PSCmdlet.ShouldProcess("LocalMachine\CA\$thumb", 'Remove ZTNA intermediate certificate')) {
            Remove-Item -LiteralPath "Cert:\LocalMachine\CA\$thumb" -Force
        }
    }
}

if ($WhatIfPreference) {
    Write-Host ''
    Write-Host 'WHATIF COMPLETE - no files, ACLs, services or certificates were changed.'
} else {
    Write-Host ''
    Write-Host 'UNINSTALL OK'
}
Write-Host "Service    : $ServiceName"
Write-Host "InstallDir : $InstallDir"
if ($PurgeIdentity) {
    Write-Host 'Identity   : purged (KeysDir, ConfigDir, ZTNA certificates)'
} elseif ($RemoveFiles) {
    Write-Host 'Identity   : kept (KeysDir, certificates); ConfigDir removed (-RemoveFiles)'
} else {
    Write-Host 'Identity   : kept (ConfigDir, KeysDir, certificates, enrollment)'
}
