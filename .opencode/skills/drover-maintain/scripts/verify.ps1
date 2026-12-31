# Discord Drover verification: fmt, core tests, release builds, carrier exports.
# Usage (from repo root): .\.opencode\skills\drover-maintain\scripts\verify.ps1
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
Set-Location $root

function Fail([string]$msg) { Write-Host "FAIL: $msg"; exit 1 }
function Ok([string]$msg) { Write-Host "OK:   $msg" }

# 1. Format
cargo fmt --all --check
if ($LASTEXITCODE -ne 0) { Fail 'cargo fmt --all --check' }
Ok 'cargo fmt'

# 2. Unit tests (documented command, activates MSVC env). Tests write to
#    TEMP; redirect it into target\test-temp so workspace-built test binaries
#    work even when the environment restricts profile writes.
$testTemp = Join-Path $root 'target\test-temp'
New-Item -ItemType Directory -Force -Path $testTemp | Out-Null
$savedTemp = $env:TEMP
$savedTmp = $env:TMP
try {
    $env:TEMP = $testTemp
    $env:TMP = $testTemp
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1') test --workspace
    if ($LASTEXITCODE -ne 0) { Fail 'cargo test --workspace' }
} finally {
    $env:TEMP = $savedTemp
    $env:TMP = $savedTmp
}
Ok 'workspace tests passed'

# 3. Release builds of both carriers
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1') build --release -p drover-dll -p drover-coremsg
if ($LASTEXITCODE -ne 0) { Fail 'release build' }
$verDll = Join-Path $root 'target\release\version.dll'
$cmDll = Join-Path $root 'target\release\CoreMessaging.dll'
foreach ($f in @($verDll, $cmDll)) {
    if (!(Test-Path $f)) { Fail "missing $f" }
    Ok ("built {0} ({1} bytes)" -f (Split-Path $f -Leaf), (Get-Item $f).Length)
}

# 4. Export checks
$dumpbin = Get-ChildItem 'C:\Program Files (x86)\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' -ErrorAction SilentlyContinue |
    Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
if (-not $dumpbin) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vsPath) {
            $dumpbin = Get-ChildItem (Join-Path $vsPath 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe') -ErrorAction SilentlyContinue |
                Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
        }
    }
}
if (-not $dumpbin) { Fail 'dumpbin.exe not found (install MSVC build tools)' }

function Get-Exports([string]$dll) {
    $out = & $dumpbin /nologo /exports $dll
    if ($LASTEXITCODE -ne 0) { Fail "dumpbin failed for $dll" }
    $names = @()
    foreach ($line in $out) {
        if ($line -match '^\s+\d+\s+[0-9A-Fa-f]+\s+(?:[0-9A-Fa-f]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\b') {
            $names += $Matches[1]
        }
    }
    return $names
}

$versionExpected = @(
    'GetFileVersionInfoA', 'GetFileVersionInfoByHandle', 'GetFileVersionInfoExA',
    'GetFileVersionInfoExW', 'GetFileVersionInfoSizeA', 'GetFileVersionInfoSizeExA',
    'GetFileVersionInfoSizeExW', 'GetFileVersionInfoSizeW', 'GetFileVersionInfoW',
    'VerFindFileA', 'VerFindFileW', 'VerInstallFileA', 'VerInstallFileW',
    'VerLanguageNameA', 'VerLanguageNameW', 'VerQueryValueA', 'VerQueryValueW'
)
$oursVersion = Get-Exports $verDll
if ($oursVersion.Count -ne 17) { Fail "version.dll exports: expected 17, got $($oursVersion.Count)" }
if (Compare-Object ($versionExpected | Sort-Object) ($oursVersion | Sort-Object)) { Fail 'version.dll export names differ' }
Ok 'version.dll: 17 exports match expected names'

$sysVersionPath = Join-Path $env:SystemRoot 'System32\version.dll'
if (Test-Path $sysVersionPath) {
    $sysVersion = Get-Exports $sysVersionPath
    if (Compare-Object ($sysVersion | Sort-Object) ($oursVersion | Sort-Object)) {
        Fail 'version.dll export names differ from System32 (export drift)'
    }
    Ok 'version.dll: names match System32'
}

$snapshot = Get-Content (Join-Path $root 'crates\drover-coremsg\coremsg-exports.txt') |
    ForEach-Object { $_.Trim() } | Where-Object { $_ }
$oursCm = Get-Exports $cmDll
$missing = @($snapshot | Where-Object { $oursCm -notcontains $_ })
if ($missing.Count -gt 0) { Fail ("CoreMessaging.dll missing exports: " + ($missing -join ', ')) }
Ok ("CoreMessaging.dll: all {0} snapshot exports present (total {1})" -f $snapshot.Count, $oursCm.Count)

# 5. Packet payload sanity (embedded template is 100 bytes)
$packet = Join-Path $root 'dist\drover-packet.bin'
if (-not (Test-Path $packet)) { Fail 'dist/drover-packet.bin missing' }
$packetLen = (Get-Item $packet).Length
if ($packetLen -ne 100) { Fail "dist/drover-packet.bin expected 100 bytes, got $packetLen" }
Ok 'dist/drover-packet.bin: 100 bytes'

Write-Host ''
Write-Host 'All automated checks passed.'
Write-Host 'Live verification (launch Discord with proxy and logs = true) is described in SKILL.md step 4.'
exit 0
