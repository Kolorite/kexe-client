param(
    [switch]$SkipServer
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "[1/4] Running unit tests..." -ForegroundColor Cyan
go test ./...
if ($LASTEXITCODE -ne 0) { throw "go test failed" }

if (-not $SkipServer) {
    Write-Host "[2/4] Building embedded mass-server (linux/amd64)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path "$root\pkg\kexecore\serverbin" | Out-Null
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -ldflags="-s -w" -o "$root\pkg\kexecore\serverbin\mass-server-linux" .\cmd\server
    $rc = $LASTEXITCODE
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    if ($rc -ne 0) { throw "mass-server linux build failed" }
}

if (Test-Path "$root\winres\winres.json") {
    Write-Host "[3/4] Embedding Windows resources..." -ForegroundColor Cyan
    Remove-Item -Force -ErrorAction SilentlyContinue "$root\cmd\kexe\rsrc_*.syso"
    go run github.com/tc-hib/go-winres@latest make --in "$root\winres\winres.json" --out "$root\cmd\kexe\rsrc" --arch amd64
    if ($LASTEXITCODE -ne 0) { throw "go-winres failed" }
}

Write-Host "[4/4] Building K.exe (windows/amd64)..." -ForegroundColor Cyan
Stop-Process -Name "k" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
go build -ldflags="-H windowsgui -s -w" -o "$root\K.exe" .\cmd\kexe
if ($LASTEXITCODE -ne 0) { throw "K.exe build failed" }
Start-Process "ie4uinit.exe" -ArgumentList "-show" -WindowStyle Hidden -ErrorAction SilentlyContinue

$info = Get-Item "$root\K.exe"
Write-Host ("Done: K.exe ({0:N1} MB)" -f ($info.Length / 1MB)) -ForegroundColor Green