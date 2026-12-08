# Reproducible Windows build for the open-cisco-zta Windows fork.
# Clones the pinned upstream tag into a clean work directory, applies the
# ordered patch series, builds with Cargo, and verifies the resulting binary.
[CmdletBinding()]
param(
    [string]$RepoUrl = 'https://github.com/LittleCrabby/open-cisco-zta.git',
    [string]$UpstreamTag = 'v0.2.4',
    [string]$ExpectedUpstreamCommit = '91eb77d6a6955b764bb81f9574f575eb6dbcfc6d',
    [string]$WorkDir = 'C:\build\open-cisco-zta',
    [string]$OutDir = 'C:\build\dist',
    [string]$GitExe = 'C:\src\tools\mingit\cmd\git.exe',
    [string]$CargoExe = (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'),
    [string]$NssmPath = 'C:\src\tools\nssm\nssm.exe',
    [string]$Features = 'vendored-openssl',
    [switch]$SkipTests,
    [switch]$KeepWorkDir
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$patchesDir = Join-Path $repoRoot 'patches\windows'
$seriesFile = Join-Path $patchesDir 'series'

function Fail([string]$Message) {
    throw $Message
}


function Invoke-Checked([string]$Exe, [string[]]$Arguments, [string]$Label) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "$Label failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $GitExe)) { Fail "git not found: $GitExe" }
if (-not (Test-Path -LiteralPath $CargoExe)) { Fail "cargo not found: $CargoExe" }
if (-not (Test-Path -LiteralPath $NssmPath)) { Fail "nssm not found: $NssmPath (download nssm 2.24 and place nssm.exe there, or pass -NssmPath)" }
if (-not (Test-Path -LiteralPath $seriesFile)) { Fail "patch series not found: $seriesFile" }

if (-not $KeepWorkDir -and (Test-Path -LiteralPath $WorkDir)) {
    $resolved = [IO.Path]::GetFullPath($WorkDir).TrimEnd('\')
    if ($resolved -notmatch '^[A-Za-z]:\\build\\') {
        Fail "Refusing to remove non-build work directory: $resolved"
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$sourceDir = Join-Path $WorkDir 'open-cisco-zta'
if (-not (Test-Path -LiteralPath (Join-Path $sourceDir '.git'))) {
    # Force LF before the checkout: Git for Windows defaults to CRLF, which
    # makes LF patch context fail to apply.
    Invoke-Checked $GitExe @('-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'clone', '--branch', $UpstreamTag, $RepoUrl, $sourceDir) 'git clone'
}
Invoke-Checked $GitExe @('-C', $sourceDir, 'config', 'core.autocrlf', 'false') 'git config autocrlf'
Invoke-Checked $GitExe @('-C', $sourceDir, 'config', 'core.eol', 'lf') 'git config eol'
Invoke-Checked $GitExe @('-C', $sourceDir, 'reset', '--hard', 'HEAD') 'git reset baseline'
Invoke-Checked $GitExe @('-C', $sourceDir, 'clean', '-fd') 'git clean baseline'

$actualCommit = (& $GitExe -C $sourceDir rev-parse HEAD 2>$null).Trim()
if ($LASTEXITCODE -ne 0) { Fail 'Unable to read upstream commit' }
if ($ExpectedUpstreamCommit -and $actualCommit -ne $ExpectedUpstreamCommit) {
    Fail "Upstream commit mismatch: expected $ExpectedUpstreamCommit, got $actualCommit"
}

$patches = Get-Content -LiteralPath $seriesFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') }
if ($patches.Count -eq 0) { Fail "No patches listed in $seriesFile" }

foreach ($name in $patches) {
    $patchPath = Join-Path $patchesDir $name
    if (-not (Test-Path -LiteralPath $patchPath)) { Fail "Missing patch: $patchPath" }
    Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', '--check', $patchPath) "git apply --check $name"
    Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', $patchPath) "git apply $name"
}

$cargoDir = Split-Path -Parent $CargoExe
$env:PATH = "$cargoDir;$env:PATH"
$mingwBinutils = 'C:\src\tools\winlibs\mingw64\bin'
if (-not (Test-Path -LiteralPath (Join-Path $mingwBinutils 'dlltool.exe'))) {
    $mingwBinutils = 'C:\src\tools\mingw-binutils\mingw64\bin'
}
if (Test-Path -LiteralPath (Join-Path $mingwBinutils 'dlltool.exe')) {
    $env:PATH = "$mingwBinutils;$env:PATH"
    $gcc = Join-Path $mingwBinutils 'x86_64-w64-mingw32-gcc.exe'
    if (-not (Test-Path -LiteralPath $gcc)) { $gcc = Join-Path $mingwBinutils 'gcc.exe' }
    $env:RUSTFLAGS = (($env:RUSTFLAGS, "-Cdlltool=$(Join-Path $mingwBinutils 'dlltool.exe')", "-Clinker=$gcc") -join ' ').Trim()
}
$msysRoot = 'C:\src\tools\msys64'
$msysBin = Join-Path $msysRoot 'usr\bin'
$msysPerl = Join-Path $msysBin 'perl.exe'
$msysMake = Join-Path $msysBin 'make.exe'
if (-not (Test-Path -LiteralPath $msysPerl)) {
    Fail "MSYS2 perl not found: $msysPerl (install with: pacman -S perl make)"
}
if (-not (Test-Path -LiteralPath $msysMake)) {
    Fail "MSYS2 make not found: $msysMake (install with: pacman -S perl make)"
}
# OpenSSL's vendored build requires a Unix-path Perl with ExtUtils::MakeMaker
# and GNU make. PortableGit's trimmed Perl provides neither, so use MSYS2.
$env:PATH = "$msysBin;$env:PATH"
$perlRoot = 'C:\src\tools\strawberry-perl'
$perlExe = Join-Path $perlRoot 'perl\bin\perl.exe'
if (Test-Path -LiteralPath $perlExe) {
    # Strawberry provides nasm for OpenSSL's assembly sources. Keep it after
    # the MSYS2 bin directory so `perl` still resolves to the MSYS2 build.
    $env:PATH = "$env:PATH;$(Join-Path $perlRoot 'perl\bin');$(Join-Path $perlRoot 'c\bin')"
}
$rustcExe = Join-Path $cargoDir 'rustc.exe'
$sysroot = (& $rustcExe --print sysroot 2>$null).Trim()
$selfContained = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
if (Test-Path -LiteralPath (Join-Path $selfContained 'dlltool.exe')) {
    $env:PATH = "$selfContained;$env:PATH"
}
$rustcVersion = (& $rustcExe -Vv 2>&1 | Out-String).Trim()
$cargoVersion = (& $CargoExe -V 2>&1 | Out-String).Trim()

if (-not $SkipTests) {
    Invoke-Checked $CargoExe @('test', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml')) 'cargo test'
}

$buildArgs = @('build', '--release', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml'))
if ($Features) { $buildArgs += @('--features', $Features) }
Invoke-Checked $CargoExe $buildArgs 'cargo build'

$exe = Join-Path $sourceDir 'target\release\open-cisco-zta.exe'
if (-not (Test-Path -LiteralPath $exe)) { Fail "Build output missing: $exe" }

$versionOutput = (& $exe --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { Fail "Binary --version failed with exit code $LASTEXITCODE" }
if ($versionOutput -notmatch 'open-cisco-zta') { Fail "Unexpected --version output: $versionOutput" }

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$stage = Join-Path $OutDir "open-cisco-zta-0.2.4-win-r1-$stamp"
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'open-cisco-zta.exe') -Force
Copy-Item -LiteralPath $NssmPath -Destination (Join-Path $stage 'nssm.exe') -Force

# The deployment scripts and the runbook travel with the binary, so the stage
# directory can be copied to a target machine and installed without a repo
# checkout. install.ps1/verify.ps1 resolve their own siblings via $PSScriptRoot.
$deployDir = Join-Path $repoRoot 'packaging\windows'
foreach ($name in @('install.ps1', 'verify.ps1', 'uninstall.ps1', 'test-auth-watch.ps1', 'provision.ps1', 'DEPLOY.md')) {
    $src = Join-Path $deployDir $name
    if (-not (Test-Path -LiteralPath $src)) { Fail "Deployment file missing: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $stage $name) -Force
}

$payloadFiles = @(
    'open-cisco-zta.exe', 'nssm.exe',
    'install.ps1', 'verify.ps1', 'uninstall.ps1', 'test-auth-watch.ps1', 'provision.ps1', 'DEPLOY.md'
)
$payloadHashes = foreach ($name in $payloadFiles) {
    $p = Join-Path $stage $name
    [ordered]@{
        name = $name
        size = (Get-Item -LiteralPath $p).Length
        sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    }
}

$patchHashes = foreach ($name in $patches) {
    $p = Join-Path $patchesDir $name
    [ordered]@{ name = $name; sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
}

$manifest = [ordered]@{
    product = 'open-cisco-zta'
    version = '0.2.4'
    fork_revision = 'r1'
    upstream_tag = $UpstreamTag
    upstream_commit = $actualCommit
    patch_series = @($patchHashes)
    payload = @($payloadHashes)
    features = $Features
    rustc = $rustcVersion
    cargo = $cargoVersion
    built_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    binary = [ordered]@{
        path = 'open-cisco-zta.exe'
        size = (Get-Item -LiteralPath $exe).Length
        sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        version_output = $versionOutput
    }
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stage 'BUILD-INFO.json') -Encoding UTF8
$sumLines = foreach ($entry in $payloadHashes) {
    '{0}  {1}' -f $entry.sha256, $entry.name
}
$sumLines | Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "BUILD OK"
Write-Host "Source commit : $actualCommit"
Write-Host "Patches       : $($patches -join ', ')"
Write-Host "Binary        : $exe"
Write-Host "Version       : $versionOutput"
Write-Host "Stage         : $stage"
Write-Host "SHA256        : $($manifest.binary.sha256)"
