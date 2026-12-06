package io.kolorite.kexe

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import mobile.Mobile
import mobile.PlatformBridge
import java.lang.ref.WeakReference
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

object KexeBridge : PlatformBridge {
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var activityRef: WeakReference<MainActivity>? = null

    @Volatile
    private var coreUrl: String? = null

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
    override fun startVPN(): Int {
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
    }
}