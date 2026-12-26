# KEXE

Клиент под Windows 10/11 (x64) и Android 7.0+ (arm64 / arm32) для протокола MASS 2.7 со встроенным SSH-деплоером серверной части на Linux VDS.

[English below](#english)

## Что умеет

- Windows: режимы TUN (Wintun + gVisor с /32 маршрутом до сервера, NRPT против DNS-утечек, мгновенный reject IPv6 и QUIC UDP:443) и локальный SOCKS5
- Android 7.0+ (arm64 / arm32): VpnService + gVisor без Google Play Services, поддержка режима Lockdown, выбор приложений («Мимо VPN» / «Только через VPN»), автозапуск после перезагрузки и сброс пула при смене Wi-Fi / LTE
- MASS 2.7 (TCP Stealth + опциональный MACC UDP): по умолчанию работает в тихом режиме TCP Stealth (1 IP, 1 SNI, 1 порт, ленивый второй канал под нагрузкой). При включении MACC UDP скачивание идёт по выделенному высокому UDP-порту с ротацией токенов, UDP ACK, адаптивным контролем скорости TYAZH, XOR-FEC восстановлением потерь и автоматическим откатом на TCP
- TOSHUS 2.7 + MESS: предварительная авторизация в ClientHello.SessionID (сторонние сканеры с первого пакета уходят в сырой TCP-прокси зеркала), X25519 PFS с замаскированными метаданными, многофрагментный HelloSplit и лимиты для неавторизованных подключений
- VESUS 2.7 + AEAD: автовыбор аппаратного AES-128-GCM или ChaCha20-Poly1305 (32-бит ARM), неявный counter-nonce, дробление вложенных TLS-рукопожатий, 256-битное anti-replay окно и однородная обфускация MACC UDP без статичных байтов
- LVES 1.2 + SK / LVES+: мультиплексированный раздельный DNS без утечек AAAA / HTTPS и без отката на провайдерский DoH при активном VPN; опциональная автопроверка блокировок (включая 16 КБ троттлинг)
- POLNUG: маршрутизация с пресетами RU / Global, поддержкой CIDR и импортом/экспортом правил в JSON
- Ключи и обновления: обмен mass:// по QR-коду (камера и фото) и проверка релизов на GitHub
- SSH-деплоер: установка и удаление mass-server на Ubuntu/Debian VDS с проверкой SSH-ключа (TOFU), встроенным сканером TLS 1.3 соседей по подсети и проверкой зеркал со стороны клиента, тюнингом ядра (sysctl + BBR), SSRF-фильтром и настройкой исходящего IP (-out-ip)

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

Windows 10/11 (x64) and Android 7.0+ (arm64 / arm32) client for the MASS 2.7 protocol with a built-in SSH deployer for Linux VDS.

### Features

- Windows: TUN (Wintun + gVisor with /32 server bypass route, volatile NRPT against DNS leaks, instant IPv6 and QUIC UDP:443 reject) and local SOCKS5 proxy
- Android 7.0+ (arm64 / arm32): VpnService + gVisor without Google Play Services, Lockdown support, per-app split tunneling (bypass / include), auto-connect on boot, and Wi-Fi / LTE pool recovery
- MASS 2.7 (TCP Stealth + opt-in MACC UDP): defaults to TCP Stealth (single IP, single SNI, single port, lazy second channel under load). Optional MACC UDP accelerates downloads over a dedicated high UDP port with rotating tokens, UDP ACK, TYAZH pacing, XOR-FEC loss recovery, and automatic TCP fallback
- TOSHUS 2.7 + MESS: ClientHello.SessionID HMAC pre-auth (unauthenticated probes shunt straight to a raw TCP mirror proxy), X25519 PFS with masked metadata, multi-fragment HelloSplit, and unauthenticated scanner rate limits
- VESUS 2.7 + AEAD: adaptive AES-128-GCM / ChaCha20-Poly1305 (32-bit ARM), implicit counter-nonces, inner TLS handshake splitting, 256-packet anti-replay window, and uniform MACC UDP obfuscation with no static header bytes
- LVES 1.2 + SK / LVES+: multiplexed Split-DNS blocking AAAA / HTTPS leaks with no ISP DoH fallback while connected; optional reachability probing (including 16 KB throttling)
- POLNUG: split tunneling with RU / Global presets, CIDR matching, and JSON rule import/export
- QR and updates: mass:// QR code export/import (camera and image) and GitHub Releases update checker
- Built-in SSH deployer: install and uninstall mass-server on Ubuntu/Debian VDS with SSH TOFU host-key verification, same-subnet TLS 1.3 neighbor mirror scanner verified from the client, kernel tuning (sysctl + BBR), SSRF guard, and outbound IP policy (-out-ip)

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