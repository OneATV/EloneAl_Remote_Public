# Build all three Windows editions and embed the genuine Host-only EXE in the
# operator distribution. Run on Windows with Node/npm, Rust/MSVC and WebView2.
# No server code, deployment or testing is performed by this script.
# No special flags: installed Windows Host builds include SYSTEM desktop support.
# Portable and generated temporary packages cannot access the privileged broker.

$ErrorActionPreference = "Stop"
$desktop = Join-Path $PSScriptRoot "..\apps\desktop"
$resources = Join-Path $desktop "src-tauri\resources"
$release = Join-Path $desktop "src-tauri\target\release"
$exe = Join-Path $release "eloneal-desktop.exe"

function Assert-ExitCode([string]$Operation) {
    if ($LASTEXITCODE -ne 0) { throw "$Operation failed with exit code $LASTEXITCODE" }
}

Push-Location $desktop
try {
    & npm.cmd ci
    Assert-ExitCode "npm ci"

    $hostFeatures = "product-runtime,host-only"
    Write-Host "Building incoming-only Host edition..."
    & npm.cmd run build -- --features $hostFeatures
    Assert-ExitCode "Host edition build"
    if (-not (Test-Path $exe)) { throw "Missing Host executable: $exe" }

    New-Item -ItemType Directory -Path $resources -Force | Out-Null
    Copy-Item -LiteralPath $exe -Destination (Join-Path $resources "host-template.exe") -Force
    Copy-Item -LiteralPath $exe -Destination (Join-Path $release "eloneal-host.exe") -Force

    Write-Host "Building operator edition with the embedded Host template..."
    & npm.cmd run build -- --features product-runtime,embedded-host-template
    Assert-ExitCode "Operator support distribution build"
    if (-not (Test-Path $exe)) { throw "Missing operator executable: $exe" }

    Copy-Item -LiteralPath $exe -Destination (Join-Path $release "eloneal-operator.exe") -Force

    Write-Host "Building Host Standard edition..."
    & npm.cmd run build -- --features product-runtime,host-standard
    Assert-ExitCode "Host Standard edition build"
    if (-not (Test-Path $exe)) { throw "Missing Host Standard executable: $exe" }
    Copy-Item -LiteralPath $exe -Destination (Join-Path $release "eloneal-host-standard.exe") -Force

    Write-Host ""
    Write-Host "Done. Operator app: $(Join-Path $release "eloneal-operator.exe")"
    Write-Host "Host edition:     $(Join-Path $release "eloneal-host.exe")"
    Write-Host "Host Standard:    $(Join-Path $release "eloneal-host-standard.exe")"
    Write-Host "The operator app can now create a single configured Host EXE by pressing the button."
    Write-Host "Secure desktop (Winlogon/UAC): included for installed Host + Windows service."
    Write-Host "Portable and temporary Host remain service-independent."
} finally {
    Pop-Location
}
