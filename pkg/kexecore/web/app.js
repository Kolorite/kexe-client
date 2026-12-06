const TOKEN = window.__KEXE_TOKEN__ || "";
let lang = (window.__KEXE_LANG__ === "ru" || window.__KEXE_LANG__ === "en") ? window.__KEXE_LANG__ : "en";
let state = null;
let loadedSettings = false;
let busy = false;
let deployPoll = null;
let lastLogsText = "";
let lastNormalNav = "navMain";
let editingProfId = "";
let deployConsoleDirty = false;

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
    m_pairs: "Пары",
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
    lbl_name: "Название",
    ph_name: "Мой сервер",
    lbl_ip_port: "IP и порт",
    lbl_backup_ports: "Запасные порты",
    lbl_fp: "uTLS отпечаток",
    fp_firefox: "Firefox (рекомендуется)",
    lbl_mirrors: "Зеркала MESS (через запятую)",
    lbl_secret: "Секретный ключ TOSHUS-MESS",
    lbl_pacing: "Шейпинг пауз между пакетами (Pacing)",
    btn_save_prof: "Сохранить изменения",
    dp_title: "Установка MASS Server 1.1 на VDS",
    dp_host: "SSH IP сервера",
    dp_port: "SSH порт",
    dp_user: "Логин",
    dp_pass: "Пароль root",
    ph_dp_pass: "Пароль от VPS",
    dp_bind: "Bind IP (если 2-й IP)",
    ph_dp_bind: "Пусто = все IP",
    dp_listen: "Порт (0 = авто 443 + доп.)",
    dp_domain: "Домен (пусто = по IP)",
    ph_dp_domain: "Не требуется",
    dp_mirror: "Зеркало MESS",
    dp_out_ip: 'Исходящий IP сервера',
    dp_out_prefer4: 'IPv4 приоритет (рекомендуется)',
    dp_out_only4: 'Только IPv4',
    dp_out_auto: 'Авто (IPv4 + IPv6)',
    btn_uninstall: 'Удалить MASS Server с VDS',
    btn_uninstalling: 'Удаление...',
    confirm_uninstall: 'Удалить MASS Server с этого VDS и освободить все его порты?',
    btn_deploy: "Установить MASS Server 1.1",
    btn_deploying: "Установка...",
    dp_ready: "Готов к установке MASS 1.1. Сервер подберёт резервные порты и пул зеркал, а при обновлении сохранит текущий ключ.",
    rt_title: "Маршрутизация LVES+ и POLNUG",
    btn_clear_cache: "Сброс кэша",
    rt_preset_title: "Региональный пресет",
    rt_preset_sub: "Автовыбор по языку ОС или импорт файла",
    preset_ru: "Россия (RU)",
    preset_global: "Global",
    preset_custom: "Свой",
    btn_imp_route: "Импорт файла (.json)",
    btn_exp_route: "Экспорт файла (.json)",
    rt_lves_title: "LVES+ (пробник доступности)",
    rt_lves_desc: "Живые сайты идут мимо VDS, заблокированные - в MASS. Выкл = всё вне Direct сразу в MASS.",
    rt_doh: "Резервный DoH (через запятую)",
    rt_direct: "Всегда напрямую - POLNUG Direct",
    rt_vpn: "Всегда в туннель - POLNUG MASS",
    btn_apply_rules: "Применить правила",
    logs_title: "Журнал событий",
    btn_copy: "Копировать",
    btn_clear: "Очистить",
    info_title: "Спецификация · KEXE / MASS 1.1",
    spec_mass: "Транспортный протокол. Разделяет отправку и приём на разные каналы (Split Up/Down 2x2 с окном 1.5 МБ и мягким стартом), поддерживает мультипорт с автоперескоком и плановую ротацию пар в фоне.",
    spec_kexe: "Официальный клиент протокола MASS. Поднимает системный интерфейс Wintun с прямым /32 bypass-маршрутом до VDS, сворачивается в трей по крестику и умеет сам разворачивать сервер по SSH.",
    spec_toshus: "Входной замок. Зеркалит реальное TLS 1.3 рукопожатие из пула внешних сайтов без домена, сертификатов и привязки к часам, режет ClientHello в двух случайных точках и защищает зеркала от пустых сканеров.",
    spec_vesus: "Камуфляж потока. Подделывает TLS-отпечаток браузера (Firefox/Chrome), формирует анти-ML профиль размеров на первых 32 КБ, добавляет паддинг кадров и встречный маскировочный трафик MC.",
    spec_lves: "Раздельный DNS-резолвер. Локальные домены переводятся напрямую (77.88.8.8), зарубежные запросы и прямой TCP:53 идут строго внутри туннеля MASS, а AAAA (IPv6) гасится от утечек.",
    spec_lves_plus: "Автопробник доступности. Проверяет незнакомые сайты на блокировку и троттлинг 16 КБ: доступные пускает напрямую, заблокированные кэширует и уводит в MASS.",
    spec_polnug: "Шлюз раздельного туннелирования. Разводит трафик по спискам Direct (.ru, маркетплейсы, MAX, VK, Яндекс) и MASS (или отдаёт автоопределение на LVES+).",
    set_title: "Настройки KEXE",
    set_lang_title: "Язык / Language",
    set_lang_sub: "Автоопределение по языку Windows",
    set_theme_title: "Тема интерфейса",
    theme_dark: "Ночная тема (по умолчанию)",
    theme_light: "Дневная тема",
    set_notify_title: "Уведомления Windows",
    set_notify_on: "Показывать статус подключения",
    set_notify_off: "Отключены",
    set_autostart_title: "Автозапуск с Windows",
    set_autostart_on: "Включён (трей; для TUN нужны права Админа)",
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
    toast_dp_done: "Сервер MASS 1.1 установлен",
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
    m_pairs: "Pairs",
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
    lbl_name: "Name",
    ph_name: "My Server",
    lbl_ip_port: "IP & Port",
    lbl_backup_ports: "Backup Ports",
    lbl_fp: "uTLS Fingerprint",
    fp_firefox: "Firefox (recommended)",
    lbl_mirrors: "MESS Mirrors (comma-separated)",
    lbl_secret: "TOSHUS-MESS Secret Key",
    lbl_pacing: "Packet Pacing (inter-packet jitter)",
    btn_save_prof: "Save Changes",
    dp_title: "Deploy MASS Server 1.1 to VPS",
    dp_host: "Server SSH IP",
    dp_port: "SSH Port",
    dp_user: "Username",
    dp_pass: "Root Password",
    ph_dp_pass: "VPS root password",
    dp_bind: "Bind IP (optional)",
    ph_dp_bind: "Empty = all IPs",
    dp_listen: "Port (0 = auto 443 + backup)",
    dp_domain: "Domain (optional)",
    ph_dp_domain: "Not required",
    dp_mirror: "MESS Mirror",
    dp_out_ip: 'Server outbound IP',
    dp_out_prefer4: 'Prefer IPv4 (recommended)',
    dp_out_only4: 'IPv4 only',
    dp_out_auto: 'Auto (IPv4 + IPv6)',
    btn_uninstall: 'Uninstall MASS Server from VPS',
    btn_uninstalling: 'Removing...',
    confirm_uninstall: 'Remove MASS Server from this VPS and free all its ports?',
    btn_deploy: "Deploy MASS Server 1.1",
    btn_deploying: "Deploying...",
    dp_ready: "Ready to deploy MASS 1.1. The installer selects backup ports and TLS mirrors automatically, keeping any existing key on upgrade.",
    rt_title: "LVES+ & POLNUG Routing",
    btn_clear_cache: "Clear Cache",
    rt_preset_title: "Region Preset",
    rt_preset_sub: "Auto-picked from OS language or import JSON",
    preset_ru: "Russia (RU)",
    preset_global: "Global",
    preset_custom: "Custom",
    btn_imp_route: "Import file (.json)",
    btn_exp_route: "Export file (.json)",
    rt_lves_title: "LVES+ (Active Reachability Probe)",
    rt_lves_desc: "Reachable sites bypass the VPS; blocked sites route via MASS. Off = everything outside Direct uses MASS.",
    rt_doh: "Fallback DoH (comma-separated)",
    rt_direct: "Always Direct - POLNUG Direct",
    rt_vpn: "Always Tunnel - POLNUG MASS",
    btn_apply_rules: "Apply Rules",
    logs_title: "Event Log",
    btn_copy: "Copy",
    btn_clear: "Clear",
    info_title: "Specification · KEXE / MASS 1.1",
    spec_mass: "Transport protocol. Splits upload and download across separate channels (Split Up/Down 2x2 with a 1.5 MB stream window and soft start), supports multi-port failover and background pair rotation.",
    spec_kexe: "Official MASS client for Windows. Creates a Wintun system interface with a direct /32 VPS bypass route, minimizes to tray on close, and deploys servers over SSH.",
    spec_toshus: "Entry handshake layer. Mirrors a genuine TLS 1.3 handshake from an external mirror pool without owning a domain or certificates, applies floating 2-stage HelloSplit, and blocks idle port scanners.",
    spec_vesus: "Stream obfuscation. Imitates browser uTLS fingerprints (Firefox/Chrome), shapes the first 32 KB against ML classifiers, adds frame padding, and injects MC cover traffic.",
    spec_lves: "Split-DNS resolver. Resolves local domains directly, routes foreign DNS and raw TCP:53 strictly through the MASS tunnel, and drops AAAA (IPv6) queries to prevent leaks.",
    spec_lves_plus: "Active reachability probe. Checks unknown destinations for blocking or 16 KB throttling: direct if healthy, cached and routed through MASS if throttled.",
    spec_polnug: "Split-tunneling policy gateway. Routes traffic according to Direct/MASS rules or delegates blocked hosts to LVES+.",
    set_title: "KEXE Settings",
    set_lang_title: "Language / Язык",
    set_lang_sub: "Auto-detected from Windows UI language",
    set_theme_title: "Interface Theme",
    theme_dark: "Dark theme (default)",
    theme_light: "Light theme",
    set_notify_title: "Windows Notifications",
    set_notify_on: "Show connection status",
    set_notify_off: "Disabled",
    set_autostart_title: "Launch at Windows startup",
    set_autostart_on: "Enabled (tray; TUN requires Admin)",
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
    toast_dp_done: "MASS Server 1.1 deployed",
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
  const cb = document.getElementById('cfgAutoStart');
  if (cb) cb.checked = !!enabled;
  const lbl = document.getElementById('autostartLabel');
  if (lbl) lbl.innerText = enabled ? t('set_autostart_on') : t('set_autostart_off');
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

function openProfDetail(p) {
  editingProfId = p.id || '';
  document.getElementById('edId').value = p.id || '';
  document.getElementById('edName').value = p.name || '';
  document.getElementById('edServer').value = p.server || '';
  document.getElementById('edExtraPorts').value = p.extra_ports || '';
  document.getElementById('edSni').value = p.sni || 'www.asus.com, www.amd.com, www.yahoo.com, www.nvidia.com, www.samsung.com, www.logitech.com, www.sony.com, www.dell.com, www.hp.com, www.intel.com';
  document.getElementById('edFp').value = p.fingerprint || 'firefox';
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
    out_ip_mode: (document.getElementById('dpOutIp') ? document.getElementById('dpOutIp').value : 'prefer4')
  };
  if (!payload.host || !payload.password) {
    showToast(t('toast_dp_fields'));
    return;
  }
  const btn = document.getElementById('btnDeploy');
  btn.disabled = true;
  btn.innerText = t('btn_deploying');
  const r = await api('/api/deploy/start', {method:'POST', body:JSON.stringify(payload)});
  if (!r.ok) {
    showToast(await r.text());
    btn.disabled = false;
    btn.innerText = t('btn_deploy');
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
    btn.innerText = t('btn_deploy'); const ubtn = document.getElementById('btnUninstall'); if (ubtn) { ubtn.disabled = false; ubtn.innerText = t('btn_uninstall'); }
    if (d.done) {
      showToast(t('toast_dp_done'));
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

document.getElementById('btnNewProf').addEventListener('click', function() {
  openProfDetail({id:'', name:t('ed_new'), server:'', extra_ports:'8443, 2053', sni:'www.asus.com, www.amd.com, www.yahoo.com, www.nvidia.com, www.samsung.com, www.logitech.com, www.sony.com, www.dell.com, www.hp.com, www.intel.com', fingerprint:'firefox', secret:'', pacing:true});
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
  const payload = {
    id: document.getElementById('edId').value,
    name: document.getElementById('edName').value,
    server: document.getElementById('edServer').value,
    extra_ports: document.getElementById('edExtraPorts').value,
    sni: document.getElementById('edSni').value,
    fingerprint: document.getElementById('edFp').value,
    secret: document.getElementById('edSecret').value,
    pacing: document.getElementById('edPacing').checked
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
    const epTag = p.extra_ports ? (' [+' + p.extra_ports + ']') : '';
    body.querySelector('.srv-sub').innerText = p.server + epTag + ' · ' + (p.fingerprint || 'firefox');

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
  const rowAutoStart = document.getElementById('rowAutoStart');
  if (rowAutoStart) rowAutoStart.style.display = isAndroid ? 'none' : '';
  document.getElementById('uacBar').classList.toggle('show', !isAndroid && d.mode === 'tun' && !d.is_admin);

  const btn = document.getElementById('btnToggle');
  if (d.active) {
    btn.className = 'power-btn on';
    document.getElementById('powerTxt').innerText = t('btn_stop');
    document.getElementById('stTitle').innerText = d.mode === 'tun' ? t('st_on_tun') : t('st_on_socks');
    document.getElementById('stMeta').innerText = 'MASS ' + d.protocol_version + ' · Split 2x2 · LVES+ ' + (d.lves_plus ? t('on_short') : t('off_short'));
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
    const epList = (ap.extra_ports || '').split(',').map(function(x){ return x.trim(); }).filter(Boolean);
    const shownSrv = d.active_endpoint || ap.server;
    document.getElementById('kvSrv').innerText = shownSrv + (epList.length > 0 ? (' (+' + epList.length + ' ' + t('port_suffix') + ')') : '');

    const mList = (ap.sni || '').split(',').map(function(x){ return x.trim(); }).filter(Boolean);
    const shownMirror = d.active_mirror || mList[0] || '—';
    const extraCnt = mList.length > 1 ? (' (+' + (mList.length - 1) + ')') : '';
    document.getElementById('kvSni').innerText = shownMirror + extraCnt + ' · ' + (ap.fingerprint || 'firefox');

    document.getElementById('kvVesus').innerText = 'MC + Anti-ML 32KB' + (ap.pacing ? ' + Pacing' : '');
  } else {
    document.getElementById('kvSrv').innerText = '—';
    document.getElementById('kvSni').innerText = '—';
    document.getElementById('kvVesus').innerText = '—';
  }

  if (d.components) {
    document.getElementById('vKexe').innerText = 'v' + d.components.kexe;
    document.getElementById('vMass').innerText = 'v' + d.components.mass;
    document.getElementById('vSplit').innerText = 'v' + d.components.massproto;
    document.getElementById('vToshus').innerText = d.components.toshus;
    document.getElementById('vVesus').innerText = d.components.vesus;
    document.getElementById('vLves').innerText = d.components.lves;
    document.getElementById('vPolnug').innerText = 'v' + d.components.polnug;
  }
}

let lastProfSig = '';

async function upd() {
  if (busy) return;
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

    const sig = JSON.stringify(d.profiles || []) + d.active_profile_id;
    if (sig !== lastProfSig) {
      renderProfiles(d);
	lastProfSig = sig;
    }

    if (document.getElementById('viewLogs').classList.contains('show')) fetchLogs();
  } catch(e) {}
}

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