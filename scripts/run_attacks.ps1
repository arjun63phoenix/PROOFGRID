$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Push-Location $Root
Write-Host "Running ProofGrid unit tests + 9-case attack & load test suite..."
go test -v ./internal/... ./correlator/... ./gateway/... ./verifier/...
go test -v ./tests/attacks/...
Pop-Location
