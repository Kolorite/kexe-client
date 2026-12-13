# KEXE

Клиент под Windows 10/11 (x64) и Android 7.0+ (arm64 / arm32) для протокола MASS 2.5 со встроенным SSH-деплоером серверной части на Linux VDS.

[English below](#english)

## Что умеет

- Windows: режимы TUN (Wintun + gVisor с /32 маршрутом до сервера, мгновенный reject IPv6 и QUIC UDP:443) и локальный SOCKS5
- Android 7.0+ (arm64 / arm32): VpnService + gVisor без Google Play Services, режимы выбора приложений («Мимо VPN» / «Только через VPN»), автозапуск после перезагрузки и сброс пула при смене Wi-Fi / LTE
- MASS 2.5 Asymmetric (MACC + TYAZH + CK-FEC): исходящий трафик и реалтайм UDP (звонки, Discord, DNS) идут по TCP:443, скачивание — по UDP с адаптивным контролем скорости, XOR-FEC восстановлением потерь и автоматическим откатом на TCP при блокировке UDP
- TOSHUS 2.0 + MESS: зеркалирование TLS 1.3 с X25519 PFS, проверкой сертификата зеркала и лимитами для неавторизованных подключений
- VESUS 2.0 + AEAD: автовыбор аппаратного AES-128-GCM или ChaCha20-Poly1305 (32-бит ARM), неявный counter-nonce, соблюдение лимита TLS-записей (RFC 8446) и маскировка заголовков MACC UDP
- LVES + SK / LVES+: раздельный DNS без утечек AAAA / HTTPS и без отката на провайдерский DoH при активном VPN; автопроверка блокировок (включая 16 КБ троттлинг)
- POLNUG: маршрутизация с пресетами RU / Global, поддержкой CIDR и импортом/экспортом правил в JSON
- Ключи и обновления: обмен mass:// по QR-коду (камера и фото) и проверка релизов на GitHub
- SSH-деплоер: установка и удаление mass-server на Ubuntu/Debian VDS, автоподбор портов, мультипорт, тюнинг ядра (sysctl + BBR), SSRF-фильтр и настройка исходящего IP (-out-ip)

## Установка и сборка

Готовые сборки (KEXE-Setup-x64.exe, KEXE-Portable-x64.zip, KEXE-Android.apk) лежат во вкладке Releases.

Сборка Windows-клиента из исходников (нужен Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Сборка установщика и portable-архива (нужен Inno Setup 6/7 и wintun.dll в корне):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

Сборка Android APK (нужен Go 1.22+, gomobile, Android SDK/NDK и JDK 17):
```powershell
powershell -ExecutionPolicy Bypass -File .\build-android.ps1 -Release
```

---

<a id="english"></a>
## English

Windows 10/11 (x64) and Android 7.0+ (arm64 / arm32) client for the MASS 2.5 protocol with a built-in SSH deployer for Linux VDS.

### Features

- Windows: TUN (Wintun + gVisor with /32 server bypass route, instant IPv6 and QUIC UDP:443 reject) and local SOCKS5 proxy
- Android 7.0+ (arm64 / arm32): VpnService + gVisor without Google Play Services, per-app split tunneling (bypass / include), auto-connect on boot, and Wi-Fi / LTE pool recovery
- MASS 2.5 Asymmetric (MACC + TYAZH + CK-FEC): uplink and real-time UDP flows run over TCP:443 while downloads use UDP with adaptive pacing, XOR-FEC packet recovery, and automatic TCP fallback
- TOSHUS 2.0 + MESS: TLS 1.3 mirroring with X25519 PFS, certificate verification, and unauthenticated scanner caps
- VESUS 2.0 + AEAD: adaptive AES-128-GCM / ChaCha20-Poly1305 (32-bit ARM), implicit counter-nonces, RFC 8446 record sizing, and per-packet MACC UDP header protection
- LVES + SK / LVES+: Split-DNS blocking AAAA / HTTPS leaks with no ISP DoH fallback while connected; active reachability probing (including 16 KB throttling)
- POLNUG: split tunneling with RU / Global presets, CIDR matching, and JSON rule import/export
- QR & updates: mass:// QR code export/import (camera and image) and GitHub Releases update checker
- Built-in SSH deployer: install and uninstall mass-server on Ubuntu/Debian VDS, automatic port selection, multi-port, kernel tuning (sysctl + BBR), SSRF guard, and outbound IP policy (-out-ip)

### Install and build

Prebuilt binaries (KEXE-Setup-x64.exe, KEXE-Portable-x64.zip, KEXE-Android.apk) are available in Releases.

Build Windows client from source (requires Go 1.22+):
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Build installer and portable zip (requires Inno Setup 6/7 and wintun.dll in root):
```powershell
powershell -ExecutionPolicy Bypass -File .\release.ps1
```

Build Android APK (requires Go 1.22+, gomobile, Android SDK/NDK and JDK 17):
```powershell
powershell -ExecutionPolicy Bypass -File .\build-android.ps1 -Release
```

## License

GNU GPL-3.0 (see LICENSE). Third-party components (Wintun, gVisor, uTLS, go-webview2, gomobile, go-qrcode, gozxing) are listed in THIRD_PARTY_NOTICES.txt.
