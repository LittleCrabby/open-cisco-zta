# Static checks for the Windows deployment scripts.
#
# Scans the maintained PowerShell scripts for:
#   1. PowerShell parser errors (syntax).
#   2. Invalid [Security.Principal.WindowsBuiltInRole] enum members.
#   3. Forbidden hard-coded paths (temporary roots and literal user profiles).
#
# packaging\windows\service is the legacy production copy preserved by patch
# 0008; it is intentionally excluded unless -IncludeLegacy is passed.
#
# Exit code: 0 = all scanned scripts pass, 1 = at least one failure.

[CmdletBinding()]
param(
    [switch]$IncludeLegacy
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$targets = @()

$packagingDir = Join-Path $repoRoot 'packaging\windows'
$scriptsDir = Join-Path $repoRoot 'scripts\windows'
if (Test-Path -LiteralPath $packagingDir) {
    $targets += @(Get-ChildItem -LiteralPath $packagingDir -File -Filter '*.ps1')
}
if (Test-Path -LiteralPath $scriptsDir) {
    $targets += @(Get-ChildItem -LiteralPath $scriptsDir -File -Filter '*.ps1')
}
if ($IncludeLegacy) {
    $legacyDir = Join-Path $packagingDir 'service'
    if (Test-Path -LiteralPath $legacyDir) {
        $targets += @(Get-ChildItem -LiteralPath $legacyDir -File -Filter '*.ps1')
    }
}

$validRoles = @(
    'Administrator', 'user', 'guest', 'poweruser', 'accountoperator',
    'systemoperator', 'printoperator', 'backupoperator', 'replicator'
)

# Build the literals at runtime so this scanner does not flag itself.
$bs = [char]92
$tmpLiteral = 'C:' + $bs + 'tmp'
$tempLiteral = 'C:' + $bs + 'Temp'
$usersPrefix = 'C:' + $bs + 'Users' + $bs

$forbiddenRules = @(
    @{
        Name = 'C:' + $bs + 'tmp'
        Pattern = [regex]::Escape($tmpLiteral) + '(?![A-Za-z0-9_.-])'
    },
    @{
        Name = 'C:' + $bs + 'Temp'
        Pattern = [regex]::Escape($tempLiteral) + '(?![A-Za-z0-9_.-])'
    },
    @{
        Name = 'literal user profile path'
        Pattern = [regex]::Escape($usersPrefix) + '(?![$%{])[A-Za-z0-9._-]+'
    }
)

$failures = 0
$scanned = 0

if ($targets.Count -eq 0) {
    Write-Host 'No PowerShell scripts found to scan.'
    exit 1
}

if (-not $IncludeLegacy) {
    Write-Host '[INFO] Legacy directory excluded: packaging\windows\service (use -IncludeLegacy to scan).'
}

foreach ($file in ($targets | Sort-Object FullName)) {
    $scanned++
    $relative = $file.FullName.Substring($repoRoot.Length).TrimStart('\')
    $fileFailed = $false

    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $fileFailed = $true
        foreach ($err in $parseErrors) {
            Write-Host ("[FAIL] {0}: syntax error at line {1}: {2}" -f $relative, $err.Extent.StartLineNumber, $err.Message)
        }
    }

    $text = Get-Content -LiteralPath $file.FullName -Raw

    $enumMatches = [regex]::Matches($text, 'WindowsBuiltInRole\]\s*::\s*([A-Za-z_][A-Za-z0-9_]*)')
    foreach ($match in $enumMatches) {
        $value = $match.Groups[1].Value
        if ($validRoles -notcontains $value.ToLowerInvariant()) {
            $fileFailed = $true
            Write-Host ("[FAIL] {0}: invalid WindowsBuiltInRole value '{1}'" -f $relative, $value)
        }
    }

    foreach ($rule in $forbiddenRules) {
        $hits = [regex]::Matches($text, $rule.Pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($hit in $hits) {
            $line = 1 + ([regex]::Matches($text.Substring(0, $hit.Index), "`n")).Count
            $fileFailed = $true
            Write-Host ("[FAIL] {0}:{1}: forbidden hard-coded path ({2}): {3}" -f $relative, $line, $rule.Name, $hit.Value)
        }
    }

    if (-not $fileFailed) {
        Write-Host "[PASS] $relative"
    } else {
        $failures++
    }
}

Write-Host ''
Write-Host ("SUMMARY: {0} script(s) scanned, {1} failed." -f $scanned, $failures)
if ($failures -gt 0) { exit 1 }
exit 0
