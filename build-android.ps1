param(
    [switch]$Release,
    [switch]$Install,
    [switch]$SkipServer,
    [switch]$SkipAar
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$roots = @($env:JAVA_HOME, "C:\Android\jdk") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$javac = Get-ChildItem -Path $roots -Filter "javac.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $javac) { throw "JDK 17 (javac.exe) not found in C:\Android\jdk" }
$env:JAVA_HOME = Split-Path -Parent $javac.DirectoryName
$env:PATH = "$($javac.DirectoryName);$env:PATH"

$gopath = (go env GOPATH).Trim()
if ($gopath) {
    $goBin = Join-Path $gopath "bin"
    if (Test-Path $goBin) { $env:PATH = "$goBin;$env:PATH" }
}

$env:ANDROID_HOME = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "C:\Android\Sdk" }
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
if (-not $env:ANDROID_NDK_HOME -or -not (Test-Path $env:ANDROID_NDK_HOME)) {
    $ndkDir = Get-ChildItem -Path "$env:ANDROID_HOME\ndk" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($ndkDir) { $env:ANDROID_NDK_HOME = $ndkDir.FullName }
}
$platformTools = Join-Path $env:ANDROID_HOME "platform-tools"
if (Test-Path $platformTools) { $env:PATH = "$platformTools;$env:PATH" }

$gradleBat = "C:\Android\gradle\gradle-8.10.2\bin\gradle.bat"
if (-not (Test-Path $gradleBat)) { throw "Gradle not found at $gradleBat" }

Write-Host "[1/4] Running Go unit tests..." -ForegroundColor Cyan
go test ./...
if ($LASTEXITCODE -ne 0) { throw "go test failed" }

if (-not $SkipServer) {
    Write-Host "[2/4] Building embedded mass-server (linux/amd64)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path "$root\pkg\kexecore\serverbin" | Out-Null
    $env:GOOS = "linux"
    $env:GOARCH = "amd64"
    go build -ldflags="-s -w" -o "$root\pkg\kexecore\serverbin\mass-server-linux" .\cmd\server
    $rc = $LASTEXITCODE
    Remove-Item Env:\GOOS, Env:\GOARCH -ErrorAction SilentlyContinue
    if ($rc -ne 0) { throw "mass-server linux build failed" }
}

if (-not $SkipAar) {
    Write-Host "[3/4] Building kexecore.aar (android/arm64,android/arm)..." -ForegroundColor Cyan
    Write-Host "      NDK: $env:ANDROID_NDK_HOME" -ForegroundColor DarkGray
    if (-not $env:ANDROID_NDK_HOME) { throw "Android NDK not found under $env:ANDROID_HOME\ndk" }
    New-Item -ItemType Directory -Force -Path "$root\android\app\libs" | Out-Null
    Remove-Item Env:\GOOS, Env:\GOARCH -ErrorAction SilentlyContinue
    $env:CGO_ENABLED = "1"
    if (-not $env:GOGC) { $env:GOGC = "30" }
    if (-not $env:GOMAXPROCS) { $env:GOMAXPROCS = "2" }
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    gomobile bind -v "-target=android/arm64,android/arm" -androidapi 24 -ldflags="-s -w" -o "$root\android\app\libs\kexecore.aar" .\pkg\mobile
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    if ($rc -ne 0) { throw "gomobile bind failed (exit $rc)" }
}

$task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
Write-Host "[4/4] Building Android APK ($task)..." -ForegroundColor Cyan
Push-Location "$root\android"
$prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
& $gradleBat $task --no-daemon
$rc = $LASTEXITCODE
$ErrorActionPreference = $prev
Pop-Location
if ($rc -ne 0) { throw "Gradle $task failed" }

New-Item -ItemType Directory -Force -Path "$root\dist" | Out-Null
if ($Release) {
    $src = "$root\android\app\build\outputs\apk\release\app-release.apk"
    if (-not (Test-Path $src)) {
        $src = "$root\android\app\build\outputs\apk\release\app-release-unsigned.apk"
    }
    $dst = "$root\dist\KEXE-Android.apk"
} else {
    $src = "$root\android\app\build\outputs\apk\debug\app-debug.apk"
    $dst = "$root\dist\KEXE-Android-debug.apk"
}
Copy-Item -Force $src $dst

if ($Release) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    $sumLines = @()
    foreach ($rf in @("KEXE-Setup-x64.exe", "KEXE-Portable-x64.zip", "KEXE-Android.apk")) {
        $fp = Join-Path "$root\dist" $rf
        if (Test-Path $fp) {
            $h = (Get-FileHash -Path $fp -Algorithm SHA256).Hash.ToLower()
            $sumLines += "$h  $rf"
        }
    }
    if ($sumLines.Count -gt 0) {
        [System.IO.File]::WriteAllText((Join-Path "$root\dist" "SHA256SUMS.txt"), ($sumLines -join "`n") + "`n", $utf8NoBom)
    }
}

$info = Get-Item $dst
Write-Host ("Done: {0} ({1:N2} MB)" -f $dst, ($info.Length / 1MB)) -ForegroundColor Green

if ($Install) {
    adb install -r $dst
    if ($LASTEXITCODE -eq 0) {
        adb shell am start -n io.kolorite.kexe/.MainActivity
    }
}