package io.kolorite.kexe

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import mobile.Mobile
import mobile.PlatformBridge
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

object KexeBridge : PlatformBridge {
    private const val PREFS_NAME = "kexe_prefs"
    private const val KEY_AUTOSTART_BOOT = "autostart_boot"

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var activityRef: WeakReference<MainActivity>? = null

    @Volatile
    private var coreUrl: String? = null

    private val startVpnLock = Any()

    private val permLock = Any()
    private var permLatch: CountDownLatch? = null
    private var permGranted: Boolean = false

    private val startLock = Any()
    private var startLatch: CountDownLatch? = null
    private var startedFd: Int = -1
    private var startErr: String? = null

    fun ensureStarted(context: Context): String {
        appContext = context.applicationContext
        coreUrl?.let { return it }
        synchronized(this) {
            coreUrl?.let { return it }
            val url = Mobile.start(context.applicationContext.filesDir.absolutePath, this)
            coreUrl = url
            return url
        }
    }

    fun isAutoStartEnabled(context: Context): Boolean {
        return try {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_AUTOSTART_BOOT, false)
        } catch (_: Throwable) {
            false
        }
    }

    fun attachActivity(activity: MainActivity) {
        appContext = activity.applicationContext
        activityRef = WeakReference(activity)
    }

    fun detachActivity(activity: MainActivity) {
        if (activityRef?.get() === activity) {
            activityRef = null
        }
    }

    fun onVpnPermissionResult(granted: Boolean) {
        synchronized(permLock) {
            permGranted = granted
            permLatch?.countDown()
        }
    }

    fun onVpnEstablished(fd: Int, error: String?) {
        synchronized(startLock) {
            startedFd = fd
            startErr = error
            startLatch?.countDown()
        }
    }

    override fun protectSocket(fd: Int): Boolean {
        val svc = KexeVpnService.instance ?: return true
        return svc.protect(fd)
    }

    @Throws(Exception::class)
    override fun startVPN(excludedAppsCSV: String, splitMode: String): Int {
        synchronized(startVpnLock) {
            val ctx = appContext ?: throw Exception("Android context not ready")
            val prep = VpnService.prepare(ctx)
            if (prep != null) {
                val act = activityRef?.get()
                    ?: throw Exception("Откройте окно KEXE для выдачи разрешения на VPN")
                val latch = CountDownLatch(1)
                synchronized(permLock) {
                    permGranted = false
                    permLatch = latch
                }
                mainHandler.post {
                    act.requestVpnPermission(prep)
                }
                if (!latch.await(30, TimeUnit.SECONDS)) {
                    throw Exception("Таймаут запроса разрешения VPN")
                }
                if (!permGranted) {
                    throw Exception("Разрешение на VPN отклонено пользователем")
                }
            }

            val latch = CountDownLatch(1)
            synchronized(startLock) {
                startedFd = -1
                startErr = null
                startLatch = latch
            }

            val intent = Intent(ctx, KexeVpnService::class.java).apply {
                action = KexeVpnService.ACTION_START
                putExtra(KexeVpnService.EXTRA_EXCLUDED_APPS, excludedAppsCSV)
                putExtra(KexeVpnService.EXTRA_APP_SPLIT_MODE, splitMode)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }

            if (!latch.await(12, TimeUnit.SECONDS)) {
                throw Exception("Таймаут запуска Android VpnService")
            }
            if (startedFd < 0) {
                throw Exception(startErr ?: "Не удалось поднять Android TUN")
            }
            return startedFd
        }
    }

    override fun stopVPN() {
        val ctx = appContext ?: return
        val svc = KexeVpnService.instance
        if (svc != null) {
            svc.stopTunnel()
        } else {
            val intent = Intent(ctx, KexeVpnService::class.java).apply {
                action = KexeVpnService.ACTION_STOP
            }
            try {
                ctx.startService(intent)
            } catch (_: Throwable) {
            }
        }
    }

    @Throws(Exception::class)
    override fun copyToClipboard(text: String) {
        val ctx = appContext ?: throw Exception("Context unavailable")
        val latch = CountDownLatch(1)
        var err: Throwable? = null
        mainHandler.post {
            try {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("KEXE", text))
            } catch (t: Throwable) {
                err = t
            } finally {
                latch.countDown()
            }
        }
        latch.await(2, TimeUnit.SECONDS)
        err?.let { throw Exception(it.message ?: "Clipboard error") }
    }

    override fun systemLang(): String {
        val code = Locale.getDefault().language.lowercase(Locale.US)
        return if (code.startsWith("ru")) "ru" else "en"
    }

    override fun onVPNStateChanged(active: Boolean) {
        KexeVpnService.instance?.updateNotification(active)
        appContext?.let { KexeTileService.requestUpdate(it) }
    }

    override fun isAutoStartEnabled(): Boolean {
        val ctx = appContext ?: return false
        return isAutoStartEnabled(ctx)
    }

    @Throws(Exception::class)
    override fun setAutoStart(enable: Boolean) {
        val ctx = appContext ?: throw Exception("Context unavailable")
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_AUTOSTART_BOOT, enable)
            .apply()
    }

    @Throws(Exception::class)
    override fun listInstalledApps(): String {
        val ctx = appContext ?: return "[]"
        val pm = ctx.packageManager
        val intent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, 0)
        }

        val seen = HashSet<String>()
        val items = ArrayList<Pair<String, String>>(resolved.size)
        for (ri in resolved) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == ctx.packageName || !seen.add(pkg)) continue
            val label = try {
                ri.loadLabel(pm)?.toString()?.trim()
            } catch (_: Throwable) {
                null
            }
            val name = if (!label.isNullOrEmpty()) label else pkg
            items.add(Pair(name, pkg))
        }

        items.sortWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.first })

        val arr = JSONArray()
        for ((name, pkg) in items) {
            val obj = JSONObject()
            obj.put("name", name)
            obj.put("package", pkg)
            arr.put(obj)
        }
        return arr.toString()
    }

    @Throws(Exception::class)
    override fun openURL(rawURL: String) {
        val ctx = appContext ?: throw Exception("Context unavailable")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawURL)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        ctx.startActivity(intent)
    }
}