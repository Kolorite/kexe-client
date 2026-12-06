# KEXE

Клиент под Windows 10/11 (x64) и Android 7.0+ (arm64) для протокола MASS 1.1 со встроенным SSH-деплоером серверной части на Linux VDS.

[English below](#english)

## Что умеет

- Windows: режимы TUN (Wintun + gVisor с прямым /32 маршрутом до сервера) и локальный SOCKS5
- Android 7.0+ (arm64): режим VPN (VpnService + gVisor) с IPv6-заглушкой против утечек
- MASS 1.1 (Split 2x2): раздельные каналы на вход и выход, мягкий старт, мультипорт с переключением и фоновая ротация пар
- TOSHUS + MESS: зеркалирование TLS 1.3 рукопожатия через пул из 10 внешних доменов (свой домен и сертификаты не нужны) и 2-этапный HelloSplit
- VESUS + MC: отпечатки uTLS (Firefox / Chrome), профилирование первых 32 КБ потока, паддинг и встречный трафик
- LVES + SK / LVES+: раздельный DNS без утечек IPv6 и автопроверка заблокированных доменов (включая троттлинг 16 КБ)
- POLNUG: маршрутизация с пресетами RU / Global и импортом/экспортом правил в JSON
- SSH-деплоер в интерфейсе: установка и удаление `mass-server` на Ubuntu/Debian VDS, автоподбор свободных портов и выбор режима исходящего IP (`-out-ip`)

## Установка и сборка

Готовые сборки (`KEXE-Setup-x64.exe`, `KEXE-Portable-x64.zip`, `KEXE-Android-arm64.apk`) лежат во вкладке Releases.

Сборка Windows-клиента из исходников (нужен Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Сборка установщика и portable-архива (нужен Inno Setup 6/7 и `wintun.dll` в корне):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

Сборка Android APK (нужен Go 1.22+, `gomobile`, Android SDK/NDK и JDK 17):
```powershell
powershell -ExecutionPolicy Bypass -File .\build-android.ps1 -Release
```

---

<a id="english"></a>
## English

Windows 10/11 (x64) and Android 7.0+ (arm64) client for the MASS 1.1 protocol with a built-in SSH deployer for Linux VDS.

### Features

- Windows: TUN (Wintun + gVisor with `/32` VPS bypass route) and local SOCKS5 proxy
- Android 7.0+ (arm64): VPN mode (`VpnService` + gVisor) with IPv6 leak blocking
- MASS 1.1 (Split 2x2): separate up/down channels, soft start, multi-port failover, background pair rotation
- TOSHUS + MESS: external TLS 1.3 mirror pool (no custom domain or certs needed) and 2-stage HelloSplit
- VESUS + MC: uTLS fingerprints (Firefox / Chrome), first-32KB shaping, frame padding, cover traffic
- LVES + SK / LVES+: Split-DNS with IPv6 leak blocking and active probing against 16 KB throttling
- POLNUG: split tunneling with RU / Global presets and JSON rule import/export
- Built-in SSH deployer: install and uninstall `mass-server` on Ubuntu/Debian VDS, automatic port selection, and outbound IP policy (`-out-ip`)

### Install and build

Prebuilt binaries (`KEXE-Setup-x64.exe`, `KEXE-Portable-x64.zip`, `KEXE-Android-arm64.apk`) are available in Releases.

Build Windows client from source (requires Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Build installer and portable zip (requires Inno Setup 6/7 and `wintun.dll` in root):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

Build Android APK (requires Go 1.22+, `gomobile`, Android SDK/NDK and JDK 17):
```powershell
powershell -ExecutionPolicy Bypass -File .\build-android.ps1 -Release
```

## License

GNU GPL-3.0 (see `LICENSE`). Third-party components (Wintun, gVisor, uTLS, go-webview2, gomobile, AndroidX/Kotlin) are listed in `THIRD_PARTY_NOTICES.txt`.
