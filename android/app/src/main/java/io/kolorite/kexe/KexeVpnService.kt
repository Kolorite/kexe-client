package io.kolorite.kexe

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import mobile.Mobile

class KexeVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.kolorite.kexe.START_VPN"
        const val ACTION_STOP = "io.kolorite.kexe.STOP_VPN"
        const val EXTRA_EXCLUDED_APPS = "io.kolorite.kexe.EXCLUDED_APPS"
        const val EXTRA_APP_SPLIT_MODE = "io.kolorite.kexe.APP_SPLIT_MODE"
        private const val CHANNEL_ID = "kexe_vpn_channel"
        private const val NOTIF_ID = 1101

        @Volatile
        var instance: KexeVpnService? = null
            private set
    }

    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val netLock = Any()
    private var currentDefaultNet: Network? = null
    private var watcherStartedAt: Long = 0L
    private var lastNetResetAt: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()

        // System Always-on VPN start (no ACTION_START extra from Go core)
        if (intent?.action != ACTION_START) {
            startForegroundCompat(buildNotification(false))
            Thread {
                try {
                    KexeBridge.ensureStarted(applicationContext)
                    if (!Mobile.isActive()) {
                        Mobile.toggle()
                    }
                    if (!Mobile.isActive()) {
                        stopTunnel()
                    }
                } catch (_: Throwable) {
                    stopTunnel()
                }
            }.start()
            return START_NOT_STICKY
        }

        startForegroundCompat(buildNotification(true))

        try {
            val builder = Builder()
                .setSession("KEXE MASS 2.5 Asymmetric")
                .setMtu(1500)
                .addAddress("10.88.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("10.88.0.1")

            try {
                builder.addAddress("fd00:10:88::2", 128)
                builder.addRoute("::", 0)
            } catch (_: Throwable) {
            }

            val splitMode = intent.getStringExtra(EXTRA_APP_SPLIT_MODE) ?: "exclude"
            val rawApps = intent.getStringExtra(EXTRA_EXCLUDED_APPS) ?: ""
            val pkgs = rawApps.split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() && it != packageName }
                .distinct()

            if (splitMode == "include" && pkgs.isNotEmpty()) {
                var addedAny = false
                for (pkg in pkgs) {
                    try {
                        builder.addAllowedApplication(pkg)
                        addedAny = true
                    } catch (_: Throwable) {
                    }
                }
                if (!addedAny) {
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (_: Throwable) {
                    }
                }
            } else {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: Throwable) {
                }
                for (pkg in pkgs) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Throwable) {
                    }
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val pfd = builder.establish()
            if (pfd == null) {
                KexeBridge.onVpnEstablished(-1, "VpnService.Builder.establish() вернул null")
                stopTunnel()
                return START_NOT_STICKY
            }

            instance = this
            registerNetWatcher()
            val fd = pfd.detachFd()
            KexeBridge.onVpnEstablished(fd, null)
        } catch (t: Throwable) {
            KexeBridge.onVpnEstablished(-1, t.message ?: "Ошибка VpnService")
            stopTunnel()
        }

        return START_NOT_STICKY
    }

    private fun registerNetWatcher() {
        unregisterNetWatcher()
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            synchronized(netLock) {
                currentDefaultNet = null
                watcherStartedAt = SystemClock.elapsedRealtime()
                lastNetResetAt = 0L
            }
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val caps = try { cm.getNetworkCapabilities(network) } catch (_: Throwable) { null }
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        return
                    }
                    var shouldReset = false
                    synchronized(netLock) {
                        val prev = currentDefaultNet
                        currentDefaultNet = network
                        val now = SystemClock.elapsedRealtime()
                        if (prev != null && prev != network &&
                            now - watcherStartedAt >= 2000L &&
                            now - lastNetResetAt >= 1500L
                        ) {
                            lastNetResetAt = now
                            shouldReset = true
                        }
                    }
                    if (shouldReset) {
                        notifyCoreNetworkChanged()
                    }
                }

                override fun onLost(network: Network) {
                    synchronized(netLock) {
                        if (currentDefaultNet == network) {
                            currentDefaultNet = null
                        }
                    }
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            netCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun unregisterNetWatcher() {
        val cb = netCallback ?: return
        netCallback = null
        synchronized(netLock) {
            currentDefaultNet = null
        }
        try {
            val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun notifyCoreNetworkChanged() {
        Thread {
            try {
                Mobile.onNetworkChanged()
            } catch (_: Throwable) {
            }
        }.start()
    }

    fun updateNotification(active: Boolean) {
        if (!active) return
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(true))
    }

    fun stopTunnel() {
        unregisterNetWatcher()
        if (instance === this) {
            instance = null
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Throwable) {
        }
        stopSelf()
        KexeTileService.requestUpdate(applicationContext)
    }

    override fun onRevoke() {
        unregisterNetWatcher()
        if (instance === this) {
            instance = null
        }
        Thread {
            try {
                Mobile.disconnect()
            } catch (_: Throwable) {
            }
        }.start()
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetWatcher()
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "KEXE VPN Tunnel",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(active: Boolean): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getActivity(this, 0, openIntent, piFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val text = if (active) "MASS 2.5 Asymmetric активен · TUN" else "MASS 2.5 Asymmetric"
        return builder
            .setContentTitle("KEXE")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }
}