# Build one Windows receiver-only Host with the familiar full-size interface.
# A separate edition: does not replace the compact Host or the full operator.
# This script does not run tests and does not deploy the server.
$ErrorActionPreference = "Stop"
$desktop = Join-Path $PSScriptRoot "..\apps\desktop"
$release = Join-Path $desktop "src-tauri\target\release"
$exe = Join-Path $release "eloneal-desktop.exe"
$output = Join-Path $release "eloneal-host-standard.exe"

Push-Location $desktop
try {
    & npm.cmd ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed with code $LASTEXITCODE" }
    & npm.cmd run build -- --features product-runtime,host-standard
    if ($LASTEXITCODE -ne 0) { throw "Host Standard build failed with code $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath $exe)) { throw "Build result missing: $exe" }

    Copy-Item -LiteralPath $exe -Destination $output -Force
    Write-Host "Host Standard: $output"
    Write-Host "This edition receives connections only. It cannot control remote PCs."
} finally {
    Pop-Location
}
