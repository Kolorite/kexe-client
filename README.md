# KEXE

Клиент под Windows 10/11 (x64) для протокола MASS 1.1 со встроенным SSH-деплоером серверной части на Linux VDS.

[English below](#english)

## Что умеет

- режимы TUN (Wintun + gVisor с прямым /32 маршрутом до сервера) и локальный SOCKS5
- MASS 1.1 (Split 2x2): раздельные каналы на вход и выход, мягкий старт, мультипорт с переключением и ротация пар в фоне
- TOSHUS + MESS: зеркалирование TLS 1.3 рукопожатия через пул из 10 внешних доменов (свой домен и сертификаты не нужны) и 2-этапный HelloSplit
- VESUS + MC: отпечатки uTLS (Firefox / Chrome), профилирование первых 32 КБ потока, паддинг и встречный трафик
- LVES + SK / LVES+: раздельный DNS без утечек IPv6 и автопроверка заблокированных доменов (включая троттлинг 16 КБ)
- POLNUG: маршрутизация с пресетами RU / Global и импортом/экспортом правил в JSON
- установка и настройка `mass-server` на Ubuntu/Debian VDS по SSH прямо из интерфейса

## Установка и сборка

Готовые сборки (`KEXE-Setup-x64.exe` и `KEXE-Portable-x64.zip`) лежат во вкладке Releases.

Сборка из исходников (нужен Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Сборка установщика и portable-архива (нужен Inno Setup 6/7 и `wintun.dll` в корне):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

---

<a id="english"></a>
## English

Windows 10/11 (x64) client for the MASS 1.1 protocol with a built-in SSH deployer for Linux VDS.

### Features

- TUN (Wintun + gVisor with `/32` VPS bypass route) and local SOCKS5 proxy
- MASS 1.1 (Split 2x2): separate up/down channels, soft start, multi-port failover, background pair rotation
- TOSHUS + MESS: external TLS 1.3 mirror pool (no custom domain or certs needed) and 2-stage HelloSplit
- VESUS + MC: uTLS fingerprints (Firefox / Chrome), first-32KB shaping, frame padding, cover traffic
- LVES + SK / LVES+: Split-DNS with IPv6 leak blocking and active probing against 16 KB throttling
- POLNUG: split tunneling with RU / Global presets and JSON rule import/export
- one-click `mass-server` setup on Ubuntu/Debian VDS over SSH from the UI

### Install and build

Prebuilt binaries (`KEXE-Setup-x64.exe` and `KEXE-Portable-x64.zip`) are available in Releases.

Build from source (requires Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Build installer and portable zip (requires Inno Setup 6/7 and `wintun.dll` in root):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

## License

GNU GPL-3.0 (see `LICENSE`). Third-party components (Wintun, gVisor, uTLS, go-webview2) are listed in `THIRD_PARTY_NOTICES.txt`.