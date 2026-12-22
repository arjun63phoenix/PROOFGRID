$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force -Path (Join-Path $Root "bin") | Out-Null

Write-Host "Building RaftKV kvnode.exe..."
Push-Location (Join-Path $Root "raftkv")
go build -o (Join-Path $Root "bin\kvnode.exe") ./cmd/kvnode
Pop-Location

Write-Host "Building ProofGrid gateway, verifier, simulator, tools..."
Push-Location $Root
go build -o (Join-Path $Root "bin\gateway.exe") ./cmd/gateway
go build -o (Join-Path $Root "bin\proofgrid-verify.exe") ./cmd/proofgrid-verify
go build -o (Join-Path $Root "bin\simulator.exe") ./cmd/simulator
go build -o (Join-Path $Root "bin\tools.exe") ./cmd/tools
Pop-Location

Write-Host "Build complete! Binaries are in $Root\bin"
