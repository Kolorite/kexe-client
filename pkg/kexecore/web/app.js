const TOKEN = window.__KEXE_TOKEN__ || "";
let lang = (window.__KEXE_LANG__ === "ru" || window.__KEXE_LANG__ === "en") ? window.__KEXE_LANG__ : "en";
let state = null;
let loadedSettings = false;
let busy = false;
let deployPoll = null;
let deployAction = 'deploy';
let lastLogsText = "";
let lastNormalNav = "navMain";
let editingProfId = "";
let deployConsoleDirty = false;
let installedAppsCache = null;
let draftExcluded = new Set();
let initialExcludedOrder = new Set();
let appsOnlySelected = false;
let draftAppMode = "exclude";

const I18N = {
  ru: {
    nav_tunnel: "Туннель",
    nav_servers: "Серверы",
    nav_deploy: "Деплой",
    nav_shield: "Щит",
    nav_logs: "Логи",
    title_info: "Архитектура MASS и KEXE",
    title_settings: "Настройки",
    uac_msg: "Для режима TUN нужны права Администратора",
    uac_btn: "От Админа",
    m_pairs: "Каналы",
    m_direct: "Прямо",
    active_node: "Активный узел",
    kv_server: "Сервер",
    kv_mirror: "Зеркало",
    kv_shield: "Защита",
    ph_import: "Вставить ключ mass://...",
    btn_import: "Импорт",
    avail_servers: "Доступные серверы",
    btn_add: "+ Добавить",
    btn_back: "← Назад",
    btn_delete: "Удалить",
    btn_copy_key: "Копировать mass://",
    btn_show_qr: "QR-код",
    title_scan_qr: "Импорт по QR-коду",
    qr_scan_title: "Импорт по QR-коду",
    qr_cam_btn: "Камера",
    qr_file_btn: "Фото / скрин",
    qr_cam_hint: "Наведите камеру на QR-код mass://",
    qr_no_cam: "Камера недоступна, выберите скриншот или фото",
    qr_decoding: "Распознаю QR-код...",
    qr_not_mass: "QR распознан, но это не ключ mass://",
    qr_bad: "Не удалось распознать QR-код",
    set_upd_title: "Обновления KEXE",
    set_upd_idle: "GitHub Releases",
    set_upd_btn: "Проверить",
    set_upd_checking: "Проверка...",
    set_upd_latest: "Установлена последняя версия",
    set_upd_avail: "Доступна версия v",
    set_upd_err: "Ошибка проверки обновлений",
    upd_download: "Скачать",
    lbl_name: "Название",
    ph_name: "Мой сервер",
    lbl_ip_port: "IP и порт",
    lbl_transport: "Транспорт",
    tr_tcp: "TCP Stealth (рекомендуется)",
    tr_macc: "MACC UDP (ускорение)",
    lbl_udp_port: "Выделенный UDP порт MACC (0 = порт сервера)",
    lbl_fp: "uTLS отпечаток",
    fp_firefox: "Firefox (рекомендуется)",
    lbl_mirrors: "Зеркало MESS (1 фиксированный SNI)",
    lbl_secret: "Секретный ключ TOSHUS-MESS",
    lbl_pacing: "Шейпинг пауз между пакетами (Pacing)",
    btn_save_prof: "Сохранить изменения",
    dp_title: "Установка MASS Server 2.7 на VDS",
    dp_host: "SSH IP сервера",
    dp_port: "SSH порт",
    dp_user: "Логин",
    dp_pass: "Пароль root",
    ph_dp_pass: "Пароль от VPS",
    dp_bind: "Bind IP (если 2-й IP)",
    ph_dp_bind: "Пусто = все IP",
    dp_listen: "Порт (0 = авто 443)",
    dp_domain: "Домен (пусто = по IP)",
    ph_dp_domain: "Не требуется",
    dp_mirror: "Зеркало MESS (auto = сосед по ASN)",
    dp_out_ip: 'Исходящий IP сервера',
    dp_out_prefer4: 'IPv4 приоритет (рекомендуется)',
    dp_out_only4: 'Только IPv4',
    dp_out_auto: 'Авто (IPv4 + IPv6)',
    dp_enable_udp: "Включить MACC UDP (ускорение)",
    dp_enable_udp_hint: "Выделенный высокий UDP-порт. Выкл = чистый TCP Stealth (тише на мобильном ТСПУ).",
    btn_uninstall: 'Удалить MASS Server с VDS',
    btn_uninstalling: 'Удаление...',
    confirm_uninstall: 'Удалить MASS Server с этого VDS и освободить все его порты?',
    btn_deploy: "Установить MASS Server 2.7",
    btn_deploying: "Установка...",
    dp_ready: "Готов к установке MASS 2.7 (1 IP = 1 SNI = 1 порт, подбор незаблокированного соседа по ASN, SSH TOFU). При обновлении сохранит текущий ключ.",
    rt_title: "Маршрутизация LVES+ и POLNUG",
    btn_clear_cache: "Сброс кэша",
    rt_apps_title: "Приложения и VPN",
    rt_apps_btn: "Выбрать ›",
    rt_apps_sub_zero: "Все приложения идут через VPN",
    rt_apps_sub_cnt: "Мимо VPN: ",
    rt_apps_sub_inc: "Только через VPN: ",
    apps_mode_exclude: "Мимо VPN",
    apps_mode_include: "Только через VPN",
    apps_hint_exclude: "Отмеченные приложения идут напрямую (банки, такси), всё остальное через KEXE.",
    apps_hint_include: "Через KEXE идут только отмеченные приложения, остальной телефон идёт напрямую.",
    set_autostart_title_android: "Автозапуск при старте телефона",
    set_autostart_on_android: "Включён (подключает VPN после загрузки)",
    ph_app_search: "Поиск по названию или пакету...",
    apps_only_sel: "Только выбранные",
    apps_show_all: "Показать все",
    apps_selected_cnt: "Выбрано: ",
    apps_loading: "Загрузка списка приложений...",
    apps_empty: "Ничего не найдено",
    apps_load_err: "Не удалось получить список приложений",
    btn_save_apps: "Сохранить исключения",
    toast_apps_saved: "Исключения сохранены",
    toast_apps_reconnect: "Сохранено · переподключитесь для применения",
    rt_preset_title: "Региональный пресет",
    rt_preset_sub: "Автовыбор по языку ОС или импорт файла",
    preset_ru: "Россия (RU)",
    preset_global: "Global",
    preset_custom: "Свой",
    btn_imp_route: "Импорт файла (.json)",
    btn_exp_route: "Экспорт файла (.json)",
    rt_lves_title: "LVES+ (пробник доступности)",
    rt_lves_desc: "Экономия VDS: проверяет новые сайты напрямую и уводит заблокированные в MASS. Для макс. приватности выключите.",
    rt_doh: "Резервный DoH (через запятую)",
    rt_direct: "Всегда напрямую - POLNUG Direct",
    rt_vpn: "Всегда в туннель - POLNUG MASS",
    btn_apply_rules: "Применить правила",
    logs_title: "Журнал событий",
    btn_copy: "Копировать",
    btn_clear: "Очистить",
    info_title: "Спецификация · KEXE / MASS 2.7",
    spec_mass: "Скрытый мультиплексированный транспорт: по умолчанию работает в режиме TCP Stealth (1 IP = 1 SNI = 1 порт, ленивый 2-й канал под нагрузкой), а опциональный MACC UDP ускоряет скачивание на выделенном высоком порту с ротацией токенов, UDP ACK, XOR-FEC, TYAZH и откатом на TCP.",
    spec_kexe: "Клиент MASS под Windows и Android на общем Go-ядре. Системный TUN (Wintun + NRPT против DNS-утечек / VpnService с поддержкой Lockdown + gVisor), мгновенный сброс IPv6 и QUIC UDP:443, пересборка пула при смене сети и SSH-деплоер с TOFU и проверкой зеркал из РФ.",
    spec_toshus: "Слой рукопожатия 2.7 с HMAC-меткой в ClientHello.SessionID: сканеры с первого пакета уходят в сырой TCP-прокси без оракулов, на чужой SNI отдаётся alert unrecognized_name, для своих: X25519 PFS с замаскированными метаданными и многофрагментный HelloSplit.",
    spec_vesus: "Потоковое шифрование (AES-128-GCM / ChaCha20-Poly1305) с неявным counter-nonce, Vision-декаплером против TLS-in-TLS, 256-битным anti-replay окном и однородной обфускацией MACC UDP без статичных байтов.",
    spec_lves: "Локальный Split-DNS на одном долгоживущем мультиплексированном стриме. Direct-домены резолвятся напрямую, остальные (A, TXT, SRV, MX) идут строго через туннель; AAAA и HTTPS подавляются.",
    spec_lves_plus: "Пробник доступности для экономии трафика VDS. Проверяет незнакомые домены напрямую на блокировку и 16 КБ троттлинг: доступные идут мимо сервера, заблокированные кэшируются и уходят в MASS. Для максимальной приватности отключается.",
    spec_polnug: "Маршрутизатор раздельного туннелирования. Разводит соединения по правилам Direct и MASS (домены, IP и CIDR-подсети), поддерживает пресеты, JSON-экспорт и выбор приложений на Android.",
    set_title: "Настройки KEXE",
    set_lang_title: "Язык / Language",
    set_lang_sub: "Автоопределение по языку системы",
    set_theme_title: "Тема интерфейса",
    theme_dark: "Ночная тема (по умолчанию)",
    theme_light: "Дневная тема",
    set_notify_title: "Уведомления Windows",
    set_notify_on: "Показывать статус подключения",
    set_notify_off: "Отключены",
    set_autostart_title: "Автозапуск с Windows",
    set_autostart_on: "Включён (трей; планировщик задач с правами Админа)",
    set_autostart_off: "Выключен",
    set_versions: "Версии компонентов",
    ver_kexe: "Клиент KEXE",
    ver_mass: "Протокол MASS",
    btn_start: "СТАРТ",
    btn_stop: "СТОП",
    btn_conn_busy: "ПОДКЛ...",
    btn_stop_busy: "СТОП...",
    st_connecting: "Подключение к MASS...",
    st_disconnecting: "Отключение...",
    st_off: "Отключено",
    st_on_tun: "Защищено · TUN",
    st_on_socks: "Защищено · SOCKS5",
    st_meta_ready_tun: "Готов к запуску · крестик свернёт в трей",
    st_meta_ready_android: "Готов к запуску · Android VpnService",
    st_meta_need_admin: "Нужны права Админа для TUN",
    st_meta_no_servers: "Добавь сервер во вкладке «Серверы» или «Деплой»",
    on_short: "ВКЛ",
    off_short: "ВЫКЛ",
    ms_unit: "мс",
    port_suffix: "порт",
    no_servers_opt: "Нет добавленных серверов",
    empty_servers: "Серверов пока нет. Вставь ключ mass:// выше, добавь вручную или разверни сервер во вкладке «Деплой».",
    ed_params: "Параметры сервера",
    ed_new: "Новый сервер",
    btn_show: "Показать",
    btn_hide: "Скрыть",
    btn_set_active: "Выбрать активным",
    btn_is_active: "✓ Текущий активный",
    chk_active: "Активный сервер",
    chk_select: "Выбрать этот сервер",
    toast_cancelled: "Отменено",
    toast_mode_tun: "Режим: TUN (весь ПК)",
    toast_mode_socks: "Режим: SOCKS5",
    toast_no_core: "Нет связи с ядром KEXE",
    toast_dp_fields: "Введи IP сервера и пароль root",
    toast_dp_done: "Сервер MASS 2.7 установлен",
    toast_uninstall_done: "MASS Server удалён с VDS",
    toast_prof_switched: "Сервер переключён",
    toast_prof_selected: "Выбран: ",
    toast_prof_active: "Выбран активным",
    toast_prof_deleted: "Сервер удалён",
    toast_need_server: "Укажи IP и порт сервера",
    toast_prof_saved: "Изменения сохранены",
    toast_key_copied: "Ключ mass:// скопирован",
    toast_copy_fail: "Не удалось скопировать",
    toast_imported: "Сервер импортирован",
    toast_rules_saved: "Правила применены",
    toast_preset_applied: "Пресет применён",
    toast_route_exported: "Файл правил сохранён",
    toast_route_imported: "Файл правил загружен",
    toast_route_bad: "Некорректный JSON-файл правил",
    toast_cache_cleared: "Кэш очищен",
    toast_logs_copied: "Логи скопированы",
    toast_copy_manual: "Скопируй вручную",
    toast_autostart_on: "Автозапуск включён",
    toast_autostart_off: "Автозапуск выключен",
    toast_notify_on: "Уведомления включены",
    toast_notify_off: "Уведомления выключены"
  },
  en: {
    nav_tunnel: "Tunnel",
    nav_servers: "Servers",
    nav_deploy: "Deploy",
    nav_shield: "Shield",
    nav_logs: "Logs",
    title_info: "MASS & KEXE Architecture",
    title_settings: "Settings",
    uac_msg: "Administrator privileges are required for TUN mode",
    uac_btn: "Run as Admin",
    m_pairs: "Links",
    m_direct: "Direct",
    active_node: "Active Node",
    kv_server: "Server",
    kv_mirror: "Mirror",
    kv_shield: "Shield",
    ph_import: "Paste mass:// key...",
    btn_import: "Import",
    avail_servers: "Available Servers",
    btn_add: "+ Add",
    btn_back: "← Back",
    btn_delete: "Delete",
    btn_copy_key: "Copy mass://",
    btn_show_qr: "QR Code",
    title_scan_qr: "Import from QR code",
    qr_scan_title: "Import from QR Code",
    qr_cam_btn: "Camera",
    qr_file_btn: "Photo / Image",
    qr_cam_hint: "Point camera at a mass:// QR code",
    qr_no_cam: "Camera unavailable, pick a photo or screenshot",
    qr_decoding: "Decoding QR code...",
    qr_not_mass: "QR decoded, but it is not a mass:// key",
    qr_bad: "Could not recognize QR code",
    set_upd_title: "KEXE Updates",
    set_upd_idle: "GitHub Releases",
    set_upd_btn: "Check",
    set_upd_checking: "Checking...",
    set_upd_latest: "You are on the latest version",
    set_upd_avail: "Update available: v",
    set_upd_err: "Failed to check updates",
    upd_download: "Download",
    lbl_name: "Name",
    ph_name: "My Server",
    lbl_ip_port: "IP & Port",
    lbl_transport: "Transport",
    tr_tcp: "TCP Stealth (recommended)",
    tr_macc: "MACC UDP (boost)",
    lbl_udp_port: "Dedicated MACC UDP Port (0 = server port)",
    lbl_fp: "uTLS Fingerprint",
    fp_firefox: "Firefox (recommended)",
    lbl_mirrors: "MESS Mirror (1 pinned SNI)",
    lbl_secret: "TOSHUS-MESS Secret Key",
    lbl_pacing: "Packet Pacing (inter-packet jitter)",
    btn_save_prof: "Save Changes",
    dp_title: "Deploy MASS Server 2.7 to VPS",
    dp_host: "Server SSH IP",
    dp_port: "SSH Port",
    dp_user: "Username",
    dp_pass: "Root Password",
    ph_dp_pass: "VPS root password",
    dp_bind: "Bind IP (optional)",
    ph_dp_bind: "Empty = all IPs",
    dp_listen: "Port (0 = auto 443)",
    dp_domain: "Domain (optional)",
    ph_dp_domain: "Not required",
    dp_mirror: "MESS Mirror (auto = ASN neighbor)",
    dp_out_ip: 'Server outbound IP',
    dp_out_prefer4: 'Prefer IPv4 (recommended)',
    dp_out_only4: 'IPv4 only',
    dp_out_auto: 'Auto (IPv4 + IPv6)',
    dp_enable_udp: "Enable MACC UDP (download boost)",
    dp_enable_udp_hint: "Dedicated high UDP port. Off = pure TCP Stealth (quieter on mobile DPI).",
    btn_uninstall: 'Uninstall MASS Server from VPS',
    btn_uninstalling: 'Removing...',
    confirm_uninstall: 'Remove MASS Server from this VPS and free all its ports?',
    btn_deploy: "Deploy MASS Server 2.7",
    btn_deploying: "Deploying...",
    dp_ready: "Ready to deploy MASS 2.7 (1 IP = 1 SNI = 1 port, verified same-ASN mirror probe, SSH TOFU). Preserves existing key on upgrade.",
    rt_title: "LVES+ & POLNUG Routing",
    btn_clear_cache: "Clear Cache",
    rt_apps_title: "Per-App VPN",
    rt_apps_btn: "Select ›",
    rt_apps_sub_zero: "All apps go through VPN",
    rt_apps_sub_cnt: "Bypass VPN: ",
    rt_apps_sub_inc: "VPN only: ",
    apps_mode_exclude: "Bypass VPN",
    apps_mode_include: "VPN Only",
    apps_hint_exclude: "Selected apps bypass the VPN directly; all other apps use KEXE.",
    apps_hint_include: "Only selected apps route through KEXE; all other apps connect directly.",
    set_autostart_title_android: "Auto-connect on boot",
    set_autostart_on_android: "Enabled (starts VPN after device boot)",
    ph_app_search: "Search app or package...",
    apps_only_sel: "Selected only",
    apps_show_all: "Show all",
    apps_selected_cnt: "Selected: ",
    apps_loading: "Loading installed apps...",
    apps_empty: "No matching apps",
    apps_load_err: "Failed to load apps",
    btn_save_apps: "Save Exclusions",
    toast_apps_saved: "Exclusions saved",
    toast_apps_reconnect: "Saved · reconnect VPN to apply",
    rt_preset_title: "Region Preset",
    rt_preset_sub: "Auto-picked from OS language or import JSON",
    preset_ru: "Russia (RU)",
    preset_global: "Global",
    preset_custom: "Custom",
    btn_imp_route: "Import file (.json)",
    btn_exp_route: "Export file (.json)",
    rt_lves_title: "LVES+ (Active Reachability Probe)",
    rt_lves_desc: "Saves VPS traffic by probing unknown sites directly first. Turn Off for maximum privacy (all non-Direct via MASS).",
    rt_doh: "Fallback DoH (comma-separated)",
    rt_direct: "Always Direct - POLNUG Direct",
    rt_vpn: "Always Tunnel - POLNUG MASS",
    btn_apply_rules: "Apply Rules",
    logs_title: "Event Log",
    btn_copy: "Copy",
    btn_clear: "Clear",
    info_title: "Specification · KEXE / MASS 2.7",
    spec_mass: "Stealth multiplexed transport: defaults to TCP Stealth (1 IP = 1 SNI = 1 port, lazy 2nd channel under load), with opt-in MACC UDP acceleration on a dedicated high port using rotating tokens, UDP ACK, XOR-FEC, TYAZH, and TCP fallback.",
    spec_kexe: "Windows and Android client on a shared Go core. System TUN (Wintun + NRPT anti-DNS-leak / VpnService with Lockdown support + gVisor), instant IPv6 and QUIC UDP:443 reject, network-change recovery, and TOFU SSH deployer with live client mirror verification.",
    spec_toshus: "TOSHUS 2.7 with ClientHello.SessionID HMAC pre-auth: active probes shunt straight to a zero-parsing raw TCP proxy, foreign SNIs receive unrecognized_name alert, and authenticated clients use X25519 PFS with masked metadata and multi-fragment HelloSplit.",
    spec_vesus: "Stream AEAD (AES-128-GCM / ChaCha20-Poly1305) with implicit counter-nonces, Vision-like anti-TLS-in-TLS decoupler, 256-packet anti-replay window, and uniform MACC UDP obfuscation with zero static bytes.",
    spec_lves: "Local Split-DNS over a single persistent multiplexed tunnel stream. Direct domains resolve locally; all other queries (A, TXT, SRV, MX) stay strictly inside the tunnel; AAAA and HTTPS are suppressed.",
    spec_lves_plus: "Reachability probe to save VPS bandwidth. Tests unknown domains directly for blocking or 16 KB throttling: reachable hosts go direct, blocked ones are cached and routed through MASS. Turn off for maximum privacy.",
    spec_polnug: "Split-tunneling policy router. Matches traffic against Direct and MASS rules (domains, IPs, and CIDR subnets), with region presets, JSON import/export, and per-app selection on Android.",
    set_title: "KEXE Settings",
    set_lang_title: "Language / Язык",
    set_lang_sub: "Auto-detected from OS language",
    set_theme_title: "Interface Theme",
    theme_dark: "Dark theme (default)",
    theme_light: "Light theme",
    set_notify_title: "Windows Notifications",
    set_notify_on: "Show connection status",
    set_notify_off: "Disabled",
    set_autostart_title: "Launch at Windows startup",
    set_autostart_on: "Enabled (tray; elevated Task Scheduler when Admin)",
    set_autostart_off: "Disabled",
    set_versions: "Component Versions",
    ver_kexe: "KEXE Client",
    ver_mass: "MASS Protocol",
    btn_start: "START",
    btn_stop: "STOP",
    btn_conn_busy: "CONN...",
    btn_stop_busy: "STOP...",
    st_connecting: "Connecting to MASS...",
    st_disconnecting: "Disconnecting...",
    st_off: "Disconnected",
    st_on_tun: "Protected · TUN",
    st_on_socks: "Protected · SOCKS5",
    st_meta_ready_tun: "Ready · close button minimizes to tray",
    st_meta_ready_android: "Ready · Android VpnService",
    st_meta_need_admin: "Admin privileges required for TUN",
    st_meta_no_servers: "Add a server in Servers or Deploy tab",
    on_short: "ON",
    off_short: "OFF",
    ms_unit: "ms",
    port_suffix: "port",
    no_servers_opt: "No servers added",
    empty_servers: "No servers yet. Paste a mass:// key above, add manually, or deploy a VPS in the Deploy tab.",
    ed_params: "Server Settings",
    ed_new: "New Server",
    btn_show: "Show",
    btn_hide: "Hide",
    btn_set_active: "Set Active",
    btn_is_active: "✓ Active Server",
    chk_active: "Active server",
    chk_select: "Select this server",
    toast_cancelled: "Cancelled",
    toast_mode_tun: "Mode: TUN (system-wide)",
    toast_mode_socks: "Mode: SOCKS5",
    toast_no_core: "Lost connection to KEXE core",
    toast_dp_fields: "Enter server IP and root password",
    toast_dp_done: "MASS Server 2.7 deployed",
    toast_uninstall_done: "MASS Server removed from VPS",
    toast_prof_switched: "Server switched",
    toast_prof_selected: "Selected: ",
    toast_prof_active: "Set as active",
    toast_prof_deleted: "Server deleted",
    toast_need_server: "Enter server IP and port",
    toast_prof_saved: "Changes saved",
    toast_key_copied: "mass:// key copied",
    toast_copy_fail: "Copy failed",
    toast_imported: "Server imported",
    toast_rules_saved: "Rules applied",
    toast_preset_applied: "Preset applied",
    toast_route_exported: "Routing file exported",
    toast_route_imported: "Routing file imported",
    toast_route_bad: "Invalid routing JSON file",
    toast_cache_cleared: "Cache cleared",
    toast_logs_copied: "Logs copied",
    toast_copy_manual: "Copy manually",
    toast_autostart_on: "Startup launch enabled",
    toast_autostart_off: "Startup launch disabled",
    toast_notify_on: "Notifications enabled",
    toast_notify_off: "Notifications disabled"
  }
};

function t(key) {
  const dict = I18N[lang] || I18N.en;
  return dict[key] !== undefined ? dict[key] : (I18N.en[key] || key);
}

function applyLangUI(nextLang) {
  lang = (nextLang === "ru" || nextLang === "en") ? nextLang : "en";
  document.documentElement.lang = lang;
  const sel = document.getElementById('cfgLang');
  if (sel) sel.value = lang;

  document.querySelectorAll('[data-i18n]').forEach(function(el) {
    const k = el.getAttribute('data-i18n');
    if (k === 'dp_ready' && deployConsoleDirty) return;
    el.innerText = t(k);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach(function(el) {
    el.placeholder = t(el.getAttribute('data-i18n-placeholder'));
  });
  document.querySelectorAll('[data-i18n-title]').forEach(function(el) {
    el.title = t(el.getAttribute('data-i18n-title'));
  });

  applyThemeUI(document.documentElement.getAttribute('data-theme') || 'dark');
  applyAutoStartUI(document.getElementById('cfgAutoStart').checked);
  applyNotifyUI(document.getElementById('cfgNotify').checked);

  const secInp = document.getElementById('edSecret');
  const secBtn = document.getElementById('btnToggleSecret');
  if (secInp && secBtn) {
    secBtn.innerText = secInp.type === 'password' ? t('btn_show') : t('btn_hide');
  }
  const edTitle = document.getElementById('edTitle');
  if (edTitle) {
    edTitle.innerText = editingProfId ? t('ed_params') : t('ed_new');
  }
  refreshActiveBtnInDetail();
  if (state) {
    renderProfiles(state);
    renderStateUI(state);
  }
}

function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({}, opts.headers, {'X-Kexe-Token': TOKEN});
  return fetch(path, opts);
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.innerText = msg;
  el.style.display = 'block';
  setTimeout(function(){ el.style.display = 'none'; }, 2400);
}

async function copyNative(text) {
  const r = await api('/api/clipboard', {method:'POST', body:JSON.stringify({text: text})});
  if (r.ok) return true;
  try { await navigator.clipboard.writeText(text); return true; } catch(e) { return false; }
}

function applyThemeUI(theme) {
  const isLight = theme === 'light';
  document.documentElement.setAttribute('data-theme', isLight ? 'light' : 'dark');
  const cb = document.getElementById('cfgLightTheme');
  if (cb) cb.checked = isLight;
  const lbl = document.getElementById('themeLabel');
  if (lbl) lbl.innerText = isLight ? t('theme_light') : t('theme_dark');
}

function applyAutoStartUI(enabled) {
  const isAndroid = state && state.platform === 'android';
  const ttl = document.getElementById('autostartTitle');
  if (ttl) ttl.innerText = isAndroid ? t('set_autostart_title_android') : t('set_autostart_title');
  const cb = document.getElementById('cfgAutoStart');
  if (cb) cb.checked = !!enabled;
  const lbl = document.getElementById('autostartLabel');
  if (lbl) {
    if (!enabled) lbl.innerText = t('set_autostart_off');
    else lbl.innerText = isAndroid ? t('set_autostart_on_android') : t('set_autostart_on');
  }
}

function applyNotifyUI(enabled) {
  const cb = document.getElementById('cfgNotify');
  if (cb) cb.checked = !!enabled;
  const lbl = document.getElementById('notifyLabel');
  if (lbl) lbl.innerText = enabled ? t('set_notify_on') : t('set_notify_off');
}

applyLangUI(lang);

const navMap = {
  navMain: 'viewMain',
  navProf: 'viewProf',
  navDeploy: 'viewDeploy',
  navRoute: 'viewRoute',
  navLogs: 'viewLogs',
  navInfo: 'viewInfo',
  navSettings: 'viewSettings'
};

function showProfList() {
  editingProfId = '';
  document.getElementById('profDetailView').classList.remove('show');
  document.getElementById('profListView').classList.add('show');
}

function syncUdpPortVisibility() {
  const tr = document.getElementById('edTransport')?.value || 'tcp';
  const wrap = document.getElementById('edUdpPortWrap');
  if (wrap) wrap.style.display = (tr === 'macc') ? '' : 'none';
}

function openProfDetail(p) {
  editingProfId = p.id || '';
  document.getElementById('edId').value = p.id || '';
  document.getElementById('edName').value = p.name || '';
  document.getElementById('edServer').value = p.server || '';
  const tr = (p.transport === 'macc') ? 'macc' : 'tcp';
  document.getElementById('edTransport').value = tr;
  document.getElementById('edUdpPort').value = p.udp_port ? String(p.udp_port) : '';
  syncUdpPortVisibility();
  const firstSni = (p.sni || '').split(',')[0].trim() || 'www.asus.com';
  document.getElementById('edSni').value = firstSni;
  document.getElementById('edFp').value = (p.fingerprint === 'chrome') ? 'chrome' : 'firefox';
  document.getElementById('edSecret').value = p.secret || '';
  document.getElementById('edSecret').type = 'password';
  document.getElementById('btnToggleSecret').innerText = t('btn_show');
  document.getElementById('edPacing').checked = p.pacing !== undefined ? p.pacing : true;
  document.getElementById('edTitle').innerText = p.id ? t('ed_params') : t('ed_new');

  const isExisting = !!p.id;
  document.getElementById('profQuickActions').style.display = isExisting ? 'grid' : 'none';
  document.getElementById('btnDelProf').style.display = isExisting ? 'inline-block' : 'none';
  refreshActiveBtnInDetail();

  document.getElementById('profListView').classList.remove('show');
  document.getElementById('profDetailView').classList.add('show');
}

function refreshActiveBtnInDetail() {
  const btn = document.getElementById('btnSetActive');
  if (!btn || !editingProfId || !state) return;
  const isAct = state.active_profile_id === editingProfId;
  btn.innerText = isAct ? t('btn_is_active') : t('btn_set_active');
  btn.className = isAct ? 'btn btn-sm btn-ok' : 'btn btn-sm';
  btn.disabled = isAct;
}

function activateView(navId) {
  const isTopOverlay = (navId === 'navInfo' || navId === 'navSettings');
  if (!isTopOverlay) lastNormalNav = navId;
  Object.keys(navMap).forEach(function(k) {
    document.getElementById(k).classList.toggle('active', k === navId);
    document.getElementById(navMap[k]).classList.toggle('show', k === navId);
  });
  if (navId === 'navProf') showProfList();
  if (navId === 'navRoute') showRouteMain();
  if (navId === 'navLogs') fetchLogs();
}

Object.keys(navMap).forEach(function(navId) {
  document.getElementById(navId).addEventListener('click', function() {
    const isTopOverlay = (navId === 'navInfo' || navId === 'navSettings');
    if (isTopOverlay && document.getElementById(navMap[navId]).classList.contains('show')) {
      activateView(lastNormalNav);
      return;
    }
    activateView(navId);
  });
});

document.getElementById('cfgLang').addEventListener('change', async function(e) {
  const nextLang = e.target.value;
  applyLangUI(nextLang);
  await api('/api/lang', {method:'POST', body:JSON.stringify({lang: nextLang})});
});

document.getElementById('cfgLightTheme').addEventListener('change', async function(e) {
  const nextTheme = e.target.checked ? 'light' : 'dark';
  applyThemeUI(nextTheme);
  await api('/api/theme', {method:'POST', body:JSON.stringify({theme: nextTheme})});
});

document.getElementById('cfgNotify').addEventListener('change', async function(e) {
  const enabled = e.target.checked;
  applyNotifyUI(enabled);
  await api('/api/notifications', {method:'POST', body:JSON.stringify({enabled: enabled})});
  showToast(enabled ? t('toast_notify_on') : t('toast_notify_off'));
});

document.getElementById('cfgAutoStart').addEventListener('change', async function(e) {
  const enabled = e.target.checked;
  const r = await api('/api/autostart', {method:'POST', body:JSON.stringify({enabled: enabled})});
  if (r.ok) {
    applyAutoStartUI(enabled);
    showToast(enabled ? t('toast_autostart_on') : t('toast_autostart_off'));
  } else {
    applyAutoStartUI(!enabled);
    showToast(await r.text());
  }
});

document.getElementById('cfgPreset').addEventListener('change', async function(e) {
  const preset = e.target.value;
  if (preset !== 'ru' && preset !== 'global') return;
  const r = await api('/api/settings/preset', {method:'POST', body:JSON.stringify({preset: preset})});
  if (r.ok) {
    const res = await r.json();
    document.getElementById('cfgDirect').value = res.force_direct || '';
    document.getElementById('cfgVpn').value = res.force_vpn || '';
    showToast(t('toast_preset_applied'));
    upd();
  }
});

document.getElementById('btnExportRoute').addEventListener('click', async function() {
  const data = {
    preset: document.getElementById('cfgPreset').value || 'custom',
    lves_plus: document.getElementById('cfgLvesPlus').checked,
    doh_urls: document.getElementById('cfgDoh').value,
    force_direct: document.getElementById('cfgDirect').value,
    force_vpn: document.getElementById('cfgVpn').value
  };
  if (state && state.platform === 'android') {
    if (await copyNative(JSON.stringify(data, null, 2))) showToast(t('toast_route_exported'));
    else showToast(t('toast_copy_fail'));
    return;
  }
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'kexe-routing.json';
  a.click();
  setTimeout(function(){ URL.revokeObjectURL(url); }, 1000);
  showToast(t('toast_route_exported'));
});

document.getElementById('btnImportRoute').addEventListener('click', function() {
  document.getElementById('routeFileInput').click();
});

document.getElementById('routeFileInput').addEventListener('change', function(e) {
  const file = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!file) return;
  const reader = new FileReader();
  reader.onload = async function() {
    try {
      const obj = JSON.parse(reader.result);
      const toStr = function(v) { return Array.isArray(v) ? v.join(', ') : (typeof v === 'string' ? v : ''); };
      const doh = toStr(obj.doh_urls) || document.getElementById('cfgDoh').value;
      const fd = toStr(obj.force_direct);
      const fv = toStr(obj.force_vpn);
      const lp = obj.lves_plus !== undefined ? !!obj.lves_plus : document.getElementById('cfgLvesPlus').checked;
      const preset = (obj.preset === 'ru' || obj.preset === 'global') ? obj.preset : 'custom';

      document.getElementById('cfgDoh').value = doh;
      document.getElementById('cfgDirect').value = fd;
      document.getElementById('cfgVpn').value = fv;
      document.getElementById('cfgLvesPlus').checked = lp;
      document.getElementById('cfgPreset').value = preset;

      const r = await api('/api/settings/save', {method:'POST', body:JSON.stringify({
        doh_urls: doh, lves_plus: lp, force_direct: fd, force_vpn: fv, preset: preset
      })});
      if (r.ok) { showToast(t('toast_route_imported')); upd(); }
      else showToast(await r.text());
    } catch(err) {
      showToast(t('toast_route_bad'));
    }
  };
  reader.readAsText(file);
});

document.getElementById('btnElevate').addEventListener('click', async function() {
  const r = await api('/api/elevate', {method:'POST'});
  if (!r.ok) showToast(t('toast_cancelled'));
});

document.getElementById('modeTun').addEventListener('click', async function() {
  await api('/api/mode', {method:'POST', body:JSON.stringify({mode:'tun'})});
  showToast(t('toast_mode_tun'));
  upd();
});

document.getElementById('modeSocks').addEventListener('click', async function() {
  await api('/api/mode', {method:'POST', body:JSON.stringify({mode:'socks'})});
  showToast(t('toast_mode_socks'));
  upd();
});

document.getElementById('btnToggle').addEventListener('click', async function() {
  if (busy) return;
  busy = true;
  const btn = document.getElementById('btnToggle');
  const wasOn = state && state.active;
  btn.classList.add('loading');
  document.getElementById('powerTxt').innerText = wasOn ? t('btn_stop_busy') : t('btn_conn_busy');
  document.getElementById('stTitle').innerText = wasOn ? t('st_disconnecting') : t('st_connecting');
  document.getElementById('stErr').innerText = '';
  try {
    const r = await api('/api/toggle', {method:'POST'});
    if (!r.ok) document.getElementById('stErr').innerText = await r.text();
  } catch(e) {
    document.getElementById('stErr').innerText = t('toast_no_core');
  }
  btn.classList.remove('loading');
  busy = false;
  upd();
});

document.getElementById('btnDeploy').addEventListener('click', async function() {
  const payload = {
    host: document.getElementById('dpHost').value.trim(),
    ssh_port: document.getElementById('dpPort').value.trim(),
    user: document.getElementById('dpUser').value.trim(),
    password: document.getElementById('dpPass').value,
    bind_ip: document.getElementById('dpBindIp').value.trim(),
    domain: document.getElementById('dpDomain').value.trim(),
    listen_port: parseInt(document.getElementById('dpListen').value, 10) || 0,
    fallback: document.getElementById('dpFallback').value.trim(),
    out_ip_mode: (document.getElementById('dpOutIp') ? document.getElementById('dpOutIp').value : 'prefer4'),
    enable_udp: !!(document.getElementById('dpEnableUdp') && document.getElementById('dpEnableUdp').checked)
  };
  if (!payload.host || !payload.password) {
    showToast(t('toast_dp_fields'));
    return;
  }
  const btn = document.getElementById('btnDeploy');
  btn.disabled = true;
  btn.innerText = t('btn_deploying');
  const ubtn = document.getElementById('btnUninstall');
  if (ubtn) ubtn.disabled = true;
  deployAction = 'deploy';
  const r = await api('/api/deploy/start', {method:'POST', body:JSON.stringify(payload)});
  if (!r.ok) {
    showToast(await r.text());
    btn.disabled = false;
    btn.innerText = t('btn_deploy');
    if (ubtn) ubtn.disabled = false;
    return;
  }
  deployConsoleDirty = true;
  if (deployPoll) clearInterval(deployPoll);
  deployPoll = setInterval(pollDeploy, 900);
  pollDeploy();
});

async function pollDeploy() {
  const r = await api('/api/deploy/status');
  if (!r.ok) return;
  const d = await r.json();
  const box = document.getElementById('dpConsole');
  box.innerText = (d.logs || []).join('\n');
  box.scrollTop = box.scrollHeight;

  if (!d.running) {
    clearInterval(deployPoll);
    deployPoll = null;
    const btn = document.getElementById('btnDeploy');
    btn.disabled = false;
    btn.innerText = t('btn_deploy');
    const ubtn = document.getElementById('btnUninstall');
    if (ubtn) {
      ubtn.disabled = false;
      ubtn.innerText = t('btn_uninstall');
    }
    if (d.done) {
      showToast(deployAction === 'uninstall' ? t('toast_uninstall_done') : t('toast_dp_done'));
      upd();
    }
  }
}

document.getElementById('quickProf').addEventListener('change', async function(e) {
  if (!e.target.value) return;
  await api('/api/profile/select', {method:'POST', body:JSON.stringify({id: e.target.value})});
  showToast(t('toast_prof_switched'));
  upd();
});

document.getElementById('edTransport')?.addEventListener('change', syncUdpPortVisibility);

document.getElementById('btnNewProf').addEventListener('click', function() {
  openProfDetail({id:'', name:t('ed_new'), server:'', extra_ports:'', sni:'www.asus.com', fingerprint:'firefox', secret:'', pacing:true, transport:'tcp', udp_port:0});
});

document.getElementById('btnProfBack').addEventListener('click', function() {
  showProfList();
});

document.getElementById('btnToggleSecret').addEventListener('click', function() {
  const inp = document.getElementById('edSecret');
  const isPass = inp.type === 'password';
  inp.type = isPass ? 'text' : 'password';
  document.getElementById('btnToggleSecret').innerText = isPass ? t('btn_hide') : t('btn_show');
});

document.getElementById('btnSetActive').addEventListener('click', async function() {
  if (!editingProfId) return;
  await api('/api/profile/select', {method:'POST', body:JSON.stringify({id: editingProfId})});
  showToast(t('toast_prof_active'));
  await upd();
  refreshActiveBtnInDetail();
});

document.getElementById('btnDelProf').addEventListener('click', async function() {
  if (!editingProfId) return;
  const r = await api('/api/profile/delete', {method:'POST', body:JSON.stringify({id: editingProfId})});
  if (!r.ok) {
    showToast(await r.text());
    return;
  }
  showToast(t('toast_prof_deleted'));
  showProfList();
  upd();
});

document.getElementById('btnSaveProf').addEventListener('click', async function() {
  const tr = document.getElementById('edTransport').value || 'tcp';
  const udpP = tr === 'macc' ? (parseInt(document.getElementById('edUdpPort').value, 10) || 0) : 0;
  const payload = {
    id: document.getElementById('edId').value,
    name: document.getElementById('edName').value,
    server: document.getElementById('edServer').value,
    extra_ports: '',
    sni: document.getElementById('edSni').value,
    fingerprint: document.getElementById('edFp').value,
    secret: document.getElementById('edSecret').value,
    pacing: document.getElementById('edPacing').checked,
    transport: tr,
    udp_port: udpP
  };
  if (!payload.server.trim()) {
    showToast(t('toast_need_server'));
    return;
  }
  const r = await api('/api/profile/save', {method:'POST', body:JSON.stringify(payload)});
  if (r.ok) {
    showToast(t('toast_prof_saved'));
    showProfList();
    upd();
  } else {
    showToast(await r.text());
  }
});

document.getElementById('btnExportProf').addEventListener('click', async function() {
  const id = editingProfId || (state && state.active_profile_id);
  if (!id) return;
  const r = await api('/api/profile/export?id=' + encodeURIComponent(id));
  if (r.ok) {
    const uri = await r.text();
    if (await copyNative(uri)) {
      showToast(t('toast_key_copied'));
    } else {
      showToast(t('toast_copy_fail'));
    }
  } else {
    showToast(await r.text());
  }
});

document.getElementById('btnImport').addEventListener('click', async function() {
  const uri = document.getElementById('impUri').value.trim();
  if (!uri) return;
  const r = await api('/api/profile/import', {method:'POST', body:JSON.stringify({uri: uri})});
  if (r.ok) { document.getElementById('impUri').value = ''; showToast(t('toast_imported')); upd(); }
  else showToast(await r.text());
});

document.getElementById('btnSaveSettings').addEventListener('click', async function() {
  document.getElementById('cfgPreset').value = 'custom';
  await api('/api/settings/save', {method:'POST', body:JSON.stringify({
    doh_urls: document.getElementById('cfgDoh').value,
    lves_plus: document.getElementById('cfgLvesPlus').checked,
    force_direct: document.getElementById('cfgDirect').value,
    force_vpn: document.getElementById('cfgVpn').value,
    preset: 'custom'
  })});
  showToast(t('toast_rules_saved'));
  upd();
});

document.getElementById('btnClearCache').addEventListener('click', async function() {
  await api('/api/clear-cache', {method:'POST'});
  showToast(t('toast_cache_cleared'));
});

document.getElementById('btnCopyLogs').addEventListener('click', async function() {
  if (!lastLogsText) return;
  if (await copyNative(lastLogsText)) showToast(t('toast_logs_copied'));
  else showToast(t('toast_copy_manual'));
});

document.getElementById('btnClearLogs').addEventListener('click', async function() {
  await api('/api/logs/clear', {method:'POST'});
  fetchLogs();
});

function renderProfiles(d) {
  const list = document.getElementById('profList');
  const sel = document.getElementById('quickProf');
  const profiles = d.profiles || [];
  list.innerHTML = '';
  sel.innerHTML = '';

  if (profiles.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.text = t('no_servers_opt');
    sel.appendChild(opt);
    sel.disabled = true;

    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.innerText = t('empty_servers');
    list.appendChild(empty);
    return;
  }

  sel.disabled = false;
  profiles.forEach(function(p) {
    const isAct = p.id === d.active_profile_id;

    const opt = document.createElement('option');
    opt.value = p.id;
    opt.text = p.name + ' (' + p.server + ')';
    if (isAct) opt.selected = true;
    sel.appendChild(opt);

    const row = document.createElement('div');
    row.className = 'srv-row' + (isAct ? ' sel' : '');

    const chk = document.createElement('button');
    chk.type = 'button';
    chk.className = 'srv-check' + (isAct ? ' active' : '');
    chk.title = isAct ? t('chk_active') : t('chk_select');
    chk.innerHTML = '<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>';
    chk.addEventListener('click', async function(ev) {
      ev.stopPropagation();
      if (isAct) return;
      await api('/api/profile/select', {method:'POST', body:JSON.stringify({id: p.id})});
      showToast(t('toast_prof_selected') + p.name);
      upd();
    });

    const body = document.createElement('div');
    body.className = 'srv-body';
    body.innerHTML = '<div class="srv-name"></div><div class="srv-sub"></div>';
    body.querySelector('.srv-name').innerText = p.name;
    const trTag = p.transport === 'macc' ? (' · MACC' + (p.udp_port ? (':' + p.udp_port) : '')) : ' · TCP Stealth';
    body.querySelector('.srv-sub').innerText = p.server + trTag + ' · ' + (p.fingerprint || 'firefox');

    const arr = document.createElement('div');
    arr.className = 'srv-arrow';
    arr.innerText = '›';

    row.addEventListener('click', function() {
      openProfDetail(p);
    });

    row.appendChild(chk);
    row.appendChild(body);
    row.appendChild(arr);
    list.appendChild(row);
  });

  refreshActiveBtnInDetail();
}

async function fetchLogs() {
  try {
    const r = await api('/api/logs');
    if (!r.ok) return;
    const items = await r.json();
    const box = document.getElementById('logBox');
    box.innerHTML = '';
    const lines = [];
    (items || []).slice().reverse().forEach(function(it) {
      const div = document.createElement('div');
      div.className = 'log-line';
      const cls = it.kind === 'err' ? 'l-err' : (it.kind === 'sys' ? 'l-sys' : (it.direct ? 'l-direct' : 'l-mass'));
      const arrow = it.kind === 'sys' || it.kind === 'err' ? '' : (it.direct ? '[DIRECT] ' : '[MASS]   ');
      div.innerHTML = '<span class="l-t"></span><span class="l-tag ' + cls + '"></span><span class="l-msg"></span>';
      div.querySelector('.l-t').innerText = it.time;
      div.querySelector('.l-tag').innerText = it.tag;
      div.querySelector('.l-msg').innerText = arrow + it.target;
      box.appendChild(div);
      lines.push(it.time + ' ' + it.tag + ' ' + arrow + it.target);
    });
    lastLogsText = lines.join('\n');
  } catch(e) {}
}

function renderStateUI(d) {
  const profiles = d.profiles || [];
  document.getElementById('modeTun').classList.toggle('active', d.mode === 'tun');
  document.getElementById('modeSocks').classList.toggle('active', d.mode === 'socks');
  const isAndroid = d.platform === 'android';
  const modeSeg = document.getElementById('modeSeg');
  if (modeSeg) modeSeg.style.display = isAndroid ? 'none' : '';
  const rowNotify = document.getElementById('rowNotify');
  if (rowNotify) rowNotify.style.display = isAndroid ? 'none' : '';
  applyAutoStartUI(!!d.autostart);
  const rowExcl = document.getElementById('rowExcludedApps');
  if (rowExcl) {
    rowExcl.style.display = isAndroid ? '' : 'none';
    const exCnt = (d.excluded_apps || []).length;
    const sub = document.getElementById('excludedAppsSub');
    if (sub) {
      if (exCnt === 0) sub.innerText = t('rt_apps_sub_zero');
      else sub.innerText = (d.app_split_mode === 'include' ? t('rt_apps_sub_inc') : t('rt_apps_sub_cnt')) + exCnt;
    }
  }
  const nbv = document.getElementById('navBrandVer');
  if (nbv && d.version) nbv.innerText = 'v' + d.version;
  const nfv = document.getElementById('navFootVer');
  if (nfv && d.version) nfv.innerText = 'v' + d.version;
  document.getElementById('uacBar').classList.toggle('show', !isAndroid && d.mode === 'tun' && !d.is_admin);

  const isMaccMode = d.active_transport === 'macc';
  const modeLabel = isMaccMode ? 'MACC UDP' : 'TCP Stealth';
  const topProto = document.getElementById('topProtoTag');
  if (topProto) topProto.innerText = 'MASS ' + (d.protocol_version || '2.7') + ' · ' + modeLabel;
  const navProto = document.getElementById('navProtoTag');
  if (navProto) navProto.innerText = 'MASS ' + (d.protocol_version || '2.7') + ' ' + (isMaccMode ? 'MACC' : 'Stealth');

  const btn = document.getElementById('btnToggle');
  if (d.active) {
    btn.className = 'power-btn on';
    document.getElementById('powerTxt').innerText = t('btn_stop');
    document.getElementById('stTitle').innerText = d.mode === 'tun' ? t('st_on_tun') : t('st_on_socks');
    let trTag = 'TCP Stealth';
    if (isMaccMode) {
      trTag = d.macc_udp_active
        ? ('MACC UDP' + (d.macc_fec_recovered > 0 ? (' [FEC ' + d.macc_fec_recovered + ']') : ''))
        : 'MACC · TCP Fallback';
    }
    document.getElementById('stMeta').innerText = 'MASS ' + d.protocol_version + ' · ' + trTag + (d.active_cipher ? (' · ' + d.active_cipher) : '') + ' · LVES+ ' + (d.lves_plus ? t('on_short') : t('off_short'));
  } else {
    btn.className = 'power-btn';
    document.getElementById('powerTxt').innerText = t('btn_start');
    document.getElementById('stTitle').innerText = t('st_off');
    if (profiles.length === 0) {
      document.getElementById('stMeta').innerText = t('st_meta_no_servers');
    } else if (d.mode === 'tun') {
      document.getElementById('stMeta').innerText = isAndroid ? t('st_meta_ready_android') : (d.is_admin ? t('st_meta_ready_tun') : t('st_meta_need_admin'));
    } else {
      document.getElementById('stMeta').innerText = 'SOCKS5 · ' + d.socks_addr;
    }
  }
  document.getElementById('stErr').innerText = d.error || '';
  if (d.active && d.ping_ms >= 0) {
    document.getElementById('mPing').innerText = d.ping_ms === 0 ? ('<1 ' + t('ms_unit')) : (d.ping_ms + ' ' + t('ms_unit'));
  } else {
    document.getElementById('mPing').innerText = '—';
  }
  document.getElementById('mPool').innerText = d.pool_active + '/' + d.pool_size + ' (' + d.rotations + ')';
  document.getElementById('mTun').innerText = d.tunneled;
  document.getElementById('mByp').innerText = d.bypassed;

  const ap = profiles.find(function(p){ return p.id === d.active_profile_id; }) || profiles[0];
  if (ap) {
    const shownSrv = d.active_endpoint || ap.server;
    const udpHint = (ap.transport === 'macc' && ap.udp_port > 0) ? (' · UDP :' + ap.udp_port) : '';
    document.getElementById('kvSrv').innerText = shownSrv + udpHint;

    const mList = (ap.sni || '').split(',').map(function(x){ return x.trim(); }).filter(Boolean);
    const shownMirror = d.active_mirror || mList[0] || '—';
    document.getElementById('kvSni').innerText = shownMirror + ' · ' + (ap.fingerprint || 'firefox');

    const trShort = ap.transport === 'macc' ? 'MACC UDP' : 'TCP Stealth';
    document.getElementById('kvVesus').innerText = trShort + ' · ' + (d.active_cipher || 'X25519 PFS') + (ap.pacing ? ' + Pacing' : '');
  } else {
    document.getElementById('kvSrv').innerText = '—';
    document.getElementById('kvSni').innerText = '—';
    document.getElementById('kvVesus').innerText = '—';
  }

  if (d.components) {
    document.getElementById('vKexe').innerText = 'v' + d.components.kexe;
    document.getElementById('vMass').innerText = 'v' + d.components.mass;
    document.getElementById('vSplit').innerText = 'v' + d.components.massproto;
    document.getElementById('vToshus').innerText = 'v' + d.components.toshus;
    document.getElementById('vVesus').innerText = 'v' + d.components.vesus;
    document.getElementById('vLves').innerText = 'v' + d.components.lves;
    document.getElementById('vPolnug').innerText = 'v' + d.components.polnug;
  }
}

let lastProfSig = '';

async function upd() {
  if (busy || document.hidden) return;
  try {
    const r = await api('/api/state');
    if (!r.ok) return;
    const d = await r.json();
    state = d;

    if (!loadedSettings) {
      if (d.lang && d.lang !== lang) applyLangUI(d.lang);
      applyThemeUI(d.theme || 'dark');
      applyAutoStartUI(!!d.autostart);
      applyNotifyUI(d.notifications !== false);
      document.getElementById('cfgPreset').value = d.routing_preset || 'custom';
      document.getElementById('cfgDoh').value = d.doh_urls;
      document.getElementById('cfgLvesPlus').checked = d.lves_plus;
      document.getElementById('cfgDirect').value = d.force_direct;
      document.getElementById('cfgVpn').value = d.force_vpn;
      loadedSettings = true;
    }

    renderStateUI(d);
    if (d.active && !autoUpdateChecked) {
      autoUpdateChecked = true;
      setTimeout(function() { checkUpdates(true); }, 2500);
    }

    const sig = JSON.stringify(d.profiles || []) + d.active_profile_id;
    if (sig !== lastProfSig) {
      renderProfiles(d);
      lastProfSig = sig;
    }

    if (document.getElementById('viewLogs').classList.contains('show')) fetchLogs();
  } catch(e) {}
}

document.addEventListener('visibilitychange', function() {
  if (!document.hidden) upd();
});
setInterval(upd, 1000);
upd();

document.getElementById('btnUninstall')?.addEventListener('click', async function() {
  const payload = {
    host: document.getElementById('dpHost').value.trim(),
    ssh_port: document.getElementById('dpPort').value.trim(),
    user: document.getElementById('dpUser').value.trim(),
    password: document.getElementById('dpPass').value
  };
  if (!payload.host || !payload.password) {
    showToast(t('toast_dp_fields'));
    return;
  }
  if (!confirm(t('confirm_uninstall'))) return;
  const ubtn = document.getElementById('btnUninstall');
  const dbtn = document.getElementById('btnDeploy');
  ubtn.disabled = true;
  if (dbtn) dbtn.disabled = true;
  ubtn.innerText = t('btn_uninstalling');
  deployAction = 'uninstall';
  const r = await api('/api/deploy/uninstall', {method:'POST', body:JSON.stringify(payload)});
  if (!r.ok) {
    showToast(await r.text());
    ubtn.disabled = false;
    if (dbtn) dbtn.disabled = false;
    ubtn.innerText = t('btn_uninstall');
    return;
  }
  deployConsoleDirty = true;
  if (deployPoll) clearInterval(deployPoll);
  deployPoll = setInterval(pollDeploy, 900);
  pollDeploy();
});

function showRouteMain() {
  const mv = document.getElementById('routeMainView');
  const av = document.getElementById('routeAppsView');
  if (av) av.classList.remove('show');
  if (mv) mv.classList.add('show');
}

function updateAppModeUI() {
  document.getElementById('appModeExclude')?.classList.toggle('active', draftAppMode !== 'include');
  document.getElementById('appModeInclude')?.classList.toggle('active', draftAppMode === 'include');
  const hint = document.getElementById('appModeHint');
  if (hint) hint.innerText = draftAppMode === 'include' ? t('apps_hint_include') : t('apps_hint_exclude');
}

function updateAppSelCount() {
  updateAppModeUI();
  const el = document.getElementById('appSelCount');
  if (el) el.innerText = t('apps_selected_cnt') + draftExcluded.size;
  const fbtn = document.getElementById('btnAppsOnlySel');
  if (fbtn) {
    fbtn.innerText = appsOnlySelected ? t('apps_show_all') : t('apps_only_sel');
    fbtn.className = appsOnlySelected ? 'btn btn-sm btn-ok' : 'btn btn-sm';
  }
}

function renderAppList() {
  const box = document.getElementById('appList');
  if (!box) return;
  updateAppSelCount();
  if (!installedAppsCache) {
    box.innerHTML = '<div class="empty-state"></div>';
    box.firstChild.innerText = t('apps_loading');
    return;
  }
  const q = (document.getElementById('appSearch')?.value || '').trim().toLowerCase();
  const filtered = installedAppsCache.filter(function(a) {
    if (appsOnlySelected && !draftExcluded.has(a.package)) return false;
    if (!q) return true;
    return a.name.toLowerCase().includes(q) || a.package.toLowerCase().includes(q);
  });
  filtered.sort(function(a, b) {
    const as = initialExcludedOrder.has(a.package) ? 0 : 1;
    const bs = initialExcludedOrder.has(b.package) ? 0 : 1;
    if (as !== bs) return as - bs;
    return a.name.localeCompare(b.name);
  });

  box.innerHTML = '';
  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.innerText = t('apps_empty');
    box.appendChild(empty);
    return;
  }

  const frag = document.createDocumentFragment();
  filtered.forEach(function(app) {
    const isSel = draftExcluded.has(app.package);
    const row = document.createElement('div');
    row.className = 'app-row' + (isSel ? ' sel' : '');

    const chk = document.createElement('span');
    chk.className = 'srv-check' + (isSel ? ' active' : '');
    chk.innerHTML = '<svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>';

    const body = document.createElement('div');
    body.className = 'srv-body';
    const nm = document.createElement('div');
    nm.className = 'srv-name';
    nm.innerText = app.name;
    const pk = document.createElement('div');
    pk.className = 'srv-sub';
    pk.innerText = app.package;
    body.appendChild(nm);
    body.appendChild(pk);

    row.addEventListener('click', function() {
      if (draftExcluded.has(app.package)) {
        draftExcluded.delete(app.package);
        row.classList.remove('sel');
        chk.classList.remove('active');
      } else {
        draftExcluded.add(app.package);
        row.classList.add('sel');
        chk.classList.add('active');
      }
      updateAppSelCount();
    });

    row.appendChild(chk);
    row.appendChild(body);
    frag.appendChild(row);
  });
  box.appendChild(frag);
}

document.getElementById('appModeExclude')?.addEventListener('click', function() {
  draftAppMode = 'exclude';
  updateAppModeUI();
});

document.getElementById('appModeInclude')?.addEventListener('click', function() {
  draftAppMode = 'include';
  updateAppModeUI();
});

document.getElementById('btnOpenApps')?.addEventListener('click', async function() {
  draftExcluded = new Set((state && state.excluded_apps) || []);
  initialExcludedOrder = new Set(draftExcluded);
  draftAppMode = (state && state.app_split_mode === 'include') ? 'include' : 'exclude';
  appsOnlySelected = false;
  const search = document.getElementById('appSearch');
  if (search) search.value = '';

  document.getElementById('routeMainView').classList.remove('show');
  document.getElementById('routeAppsView').classList.add('show');
  renderAppList();

  if (!installedAppsCache) {
    try {
      const r = await api('/api/apps');
      if (r.ok) {
        installedAppsCache = await r.json();
        renderAppList();
      } else {
        showToast(t('apps_load_err'));
      }
    } catch (e) {
      showToast(t('apps_load_err'));
    }
  }
});

document.getElementById('btnAppsBack')?.addEventListener('click', showRouteMain);

document.getElementById('btnAppsReset')?.addEventListener('click', function() {
  draftExcluded.clear();
  initialExcludedOrder.clear();
  appsOnlySelected = false;
  renderAppList();
});

document.getElementById('btnAppsOnlySel')?.addEventListener('click', function() {
  appsOnlySelected = !appsOnlySelected;
  renderAppList();
});

document.getElementById('appSearch')?.addEventListener('input', renderAppList);

document.getElementById('btnSaveApps')?.addEventListener('click', async function() {
  const btn = document.getElementById('btnSaveApps');
  btn.disabled = true;
  try {
    const r = await api('/api/apps/excluded', {
      method: 'POST',
      body: JSON.stringify({packages: Array.from(draftExcluded), mode: draftAppMode})
    });
    if (r.ok) {
      const res = await r.json();
      showToast(res.need_reconnect ? t('toast_apps_reconnect') : t('toast_apps_saved'));
      showRouteMain();
      upd();
    } else {
      showToast(await r.text());
    }
  } finally {
    btn.disabled = false;
  }
});

let qrShownUri = '';
let qrCamStream = null;
let qrScanTimer = null;
let qrScanBusy = false;
let latestUpdateUrl = '';
let autoUpdateChecked = false;

function stopQrCamera() {
  if (qrScanTimer) {
    clearInterval(qrScanTimer);
    qrScanTimer = null;
  }
  qrScanBusy = false;
  if (qrCamStream) {
    qrCamStream.getTracks().forEach(function(tr) { try { tr.stop(); } catch(e) {} });
    qrCamStream = null;
  }
  const v = document.getElementById('qrVideo');
  if (v) v.srcObject = null;
  const wrap = document.getElementById('qrVideoWrap');
  if (wrap) wrap.classList.remove('show');
}

function closeQrScanModal() {
  stopQrCamera();
  document.getElementById('qrScanModal')?.classList.remove('show');
}

async function importMassFromQrText(text) {
  const clean = (text || '').trim();
  if (!clean.startsWith('mass://')) {
    document.getElementById('qrScanStatus').innerText = t('qr_not_mass');
    return false;
  }
  const r = await api('/api/profile/import', {method:'POST', body:JSON.stringify({uri: clean})});
  if (r.ok) {
    closeQrScanModal();
    showToast(t('toast_imported'));
    upd();
    return true;
  }
  document.getElementById('qrScanStatus').innerText = await r.text();
  return false;
}

async function decodeCanvasToMass(canvas) {
  const blob = await new Promise(function(resolve) {
    canvas.toBlob(resolve, 'image/jpeg', 0.88);
  });
  if (!blob) return null;
  const r = await api('/api/qr/decode', {method:'POST', body: blob});
  if (!r.ok) return null;
  const data = await r.json();
  return data.text || null;
}

async function startQrCamera() {
  stopQrCamera();
  const st = document.getElementById('qrScanStatus');
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    st.innerText = t('qr_no_cam');
    return;
  }
  try {
    qrCamStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: 'environment' }, width: { ideal: 720 }, height: { ideal: 720 } },
      audio: false
    });
    const v = document.getElementById('qrVideo');
    v.srcObject = qrCamStream;
    await v.play();
    document.getElementById('qrVideoWrap').classList.add('show');
    st.innerText = t('qr_cam_hint');

    const canvas = document.createElement('canvas');
    qrScanTimer = setInterval(async function() {
      if (qrScanBusy || !qrCamStream || v.readyState < 2 || !v.videoWidth) return;
      qrScanBusy = true;
      try {
        const maxSide = 720;
        const scale = Math.min(1, maxSide / Math.max(v.videoWidth, v.videoHeight));
        canvas.width = Math.round(v.videoWidth * scale);
        canvas.height = Math.round(v.videoHeight * scale);
        canvas.getContext('2d').drawImage(v, 0, 0, canvas.width, canvas.height);
        const text = await decodeCanvasToMass(canvas);
        if (text) {
          await importMassFromQrText(text);
        }
      } catch(e) {}
      qrScanBusy = false;
    }, 450);
  } catch (e) {
    st.innerText = t('qr_no_cam');
  }
}

document.getElementById('btnShowQr')?.addEventListener('click', async function() {
  const id = editingProfId || (state && state.active_profile_id);
  if (!id) return;
  const r = await api('/api/profile/qr?id=' + encodeURIComponent(id));
  if (!r.ok) {
    showToast(await r.text());
    return;
  }
  const data = await r.json();
  qrShownUri = data.uri || '';
  document.getElementById('qrShowTitle').innerText = data.name || t('btn_show_qr');
  document.getElementById('qrShowImg').src = data.data_url;
  document.getElementById('qrShowModal').classList.add('show');
});

document.getElementById('btnQrShowClose')?.addEventListener('click', function() {
  document.getElementById('qrShowModal').classList.remove('show');
});

document.getElementById('qrShowModal')?.addEventListener('click', function(e) {
  if (e.target === this) this.classList.remove('show');
});

document.getElementById('btnQrCopyUri')?.addEventListener('click', async function() {
  if (!qrShownUri) return;
  if (await copyNative(qrShownUri)) showToast(t('toast_key_copied'));
  else showToast(t('toast_copy_fail'));
});

document.getElementById('btnScanQr')?.addEventListener('click', function() {
  document.getElementById('qrScanStatus').innerText = '';
  document.getElementById('qrScanModal').classList.add('show');
  if (state && state.platform === 'android') {
    startQrCamera();
  } else {
    document.getElementById('qrScanStatus').innerText = t('qr_no_cam');
  }
});

document.getElementById('btnQrScanClose')?.addEventListener('click', closeQrScanModal);

document.getElementById('qrScanModal')?.addEventListener('click', function(e) {
  if (e.target === this) closeQrScanModal();
});

document.getElementById('btnQrStartCam')?.addEventListener('click', startQrCamera);

document.getElementById('btnQrPickFile')?.addEventListener('click', function() {
  document.getElementById('qrFileInput').click();
});

document.getElementById('qrFileInput')?.addEventListener('change', function(e) {
  const file = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!file) return;
  stopQrCamera();
  const st = document.getElementById('qrScanStatus');
  st.innerText = t('qr_decoding');

  const url = URL.createObjectURL(file);
  const img = new Image();
  img.onload = async function() {
    URL.revokeObjectURL(url);
    try {
      const maxSide = 1024;
      const scale = Math.min(1, maxSide / Math.max(img.width, img.height));
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
      const text = await decodeCanvasToMass(canvas);
      if (text) {
        await importMassFromQrText(text);
      } else {
        st.innerText = t('qr_bad');
      }
    } catch (err) {
      st.innerText = t('qr_bad');
    }
  };
  img.onerror = function() {
    URL.revokeObjectURL(url);
    st.innerText = t('qr_bad');
  };
  img.src = url;
});

document.addEventListener('visibilitychange', function() {
  if (document.hidden && qrCamStream) stopQrCamera();
});

async function openExternalUrl(url) {
  if (!url) return;
  const r = await api('/api/open-url', {method:'POST', body:JSON.stringify({url: url})});
  if (!r.ok) showToast(await r.text());
}

async function checkUpdates(silent) {
  const lbl = document.getElementById('updStatusLabel');
  const btn = document.getElementById('btnCheckUpd');
  const dlBtn = document.getElementById('btnUpdDownload');
  if (!silent) {
    if (btn) btn.disabled = true;
    if (lbl) lbl.innerText = t('set_upd_checking');
  }
  try {
    const r = await api('/api/update/check');
    if (!r.ok) {
      if (!silent && lbl) lbl.innerText = t('set_upd_err');
      return;
    }
    const info = await r.json();
    if (info.has_update) {
      latestUpdateUrl = info.url || '';
      const msg = t('set_upd_avail') + info.latest;
      if (lbl) lbl.innerText = msg;
      if (dlBtn) dlBtn.style.display = '';
      const bar = document.getElementById('updBar');
      const barMsg = document.getElementById('updBarMsg');
      if (bar && barMsg) {
        barMsg.innerText = 'KEXE · ' + msg;
        bar.classList.add('show');
      }
    } else {
      if (dlBtn) dlBtn.style.display = 'none';
      if (!silent && lbl) lbl.innerText = t('set_upd_latest') + ' (v' + info.current + ')';
    }
  } catch (e) {
    if (!silent && lbl) lbl.innerText = t('set_upd_err');
  } finally {
    if (!silent && btn) btn.disabled = false;
  }
}

document.getElementById('btnCheckUpd')?.addEventListener('click', function() { checkUpdates(false); });
document.getElementById('btnUpdDownload')?.addEventListener('click', function() { openExternalUrl(latestUpdateUrl); });
document.getElementById('btnUpdBarOpen')?.addEventListener('click', function() { openExternalUrl(latestUpdateUrl); });
document.getElementById('btnUpdBarClose')?.addEventListener('click', function() {
  document.getElementById('updBar')?.classList.remove('show');
});

// Auto update check runs once VPN tunnel becomes active (manual Check button works anytime).