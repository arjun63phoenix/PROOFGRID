$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$GatewayExe = Join-Path $Root "bin\gateway.exe"

if (-not (Test-Path $GatewayExe)) {
  & (Join-Path $Root "scripts\build.ps1")
}

Push-Location $Root
Write-Host "Starting 3-node RaftKV cluster + ProofGrid Gateway & Dashboard on http://127.0.0.1:8090"
Write-Host "Press Ctrl+C to stop everything cleanly."
& $GatewayExe -manage-raft -listen 127.0.0.1:8090 -data data -keys keys -dashboard dashboard
Pop-Location
