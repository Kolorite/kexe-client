$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "=== [1/4] Full build (tests + mass-server-linux + K.exe) ===" -ForegroundColor Cyan
powershell -ExecutionPolicy Bypass -File "$root\build.ps1"
if ($LASTEXITCODE -ne 0) { throw "build.ps1 failed" }

if (-not (Test-Path "$root\wintun.dll")) {
    throw "wintun.dll not found in $root"
}

$distDir = Join-Path $root "dist"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $distDir
New-Item -ItemType Directory -Force -Path $distDir | Out-Null

Write-Host "=== [2/4] Packing clean KEXE-Portable-x64.zip ===" -ForegroundColor Cyan
$stage = Join-Path $distDir "_portable_stage"
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item "$root\K.exe" "$stage\K.exe"
Copy-Item "$root\wintun.dll" "$stage\wintun.dll"
Copy-Item "$root\LICENSE" "$stage\LICENSE"
Copy-Item "$root\THIRD_PARTY_NOTICES.txt" "$stage\THIRD_PARTY_NOTICES.txt"
New-Item -ItemType File -Force -Path "$stage\portable" | Out-Null

$zipPath = Join-Path $distDir "KEXE-Portable-x64.zip"
Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $stage

Write-Host "=== [3/4] Building KEXE-Setup-x64.exe (Inno Setup 6) ===" -ForegroundColor Cyan
$isccPaths = @(
    "${env:ProgramFiles(x86)}\Inno Setup 7\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 7\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$iscc = $isccPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}

if (-not $iscc) {
    Write-Host "Inno Setup 6 not found. Installing via winget..." -ForegroundColor Yellow
    winget install -e --id JRSoftware.InnoSetup --silent --accept-package-agreements --accept-source-agreements
    $iscc = $isccPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $iscc) {
    throw "ISCC.exe not found. Install Inno Setup 6 from https://jrsoftware.org/isdl.php and re-run release.ps1"
}

& $iscc "$root\installer\kexe.iss"
if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }

Write-Host "=== [4/4] Generating SHA256SUMS.txt ===" -ForegroundColor Cyan
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
$lines = @()
foreach ($f in @("KEXE-Setup-x64.exe", "KEXE-Portable-x64.zip")) {
    $full = Join-Path $distDir $f
    $hash = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLower()
    $lines += "$hash  $f"
}
[System.IO.File]::WriteAllText((Join-Path $distDir "SHA256SUMS.txt"), ($lines -join "`n") + "`n", $utf8NoBom)

Write-Host ""
Write-Host "RELEASE v1.3.0 READY in $distDir :" -ForegroundColor Green
Get-ChildItem $distDir | Format-Table Name, @{N="Size (MB)";E={[math]::Round($_.Length/1MB,2)}} -AutoSize