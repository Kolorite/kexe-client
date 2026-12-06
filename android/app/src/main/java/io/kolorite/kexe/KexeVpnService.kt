package io.kolorite.kexe

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import mobile.Mobile

class KexeVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.kolorite.kexe.START_VPN"
        const val ACTION_STOP = "io.kolorite.kexe.STOP_VPN"
        private const val CHANNEL_ID = "kexe_vpn_channel"
        private const val NOTIF_ID = 1101

        @Volatile
        var instance: KexeVpnService? = null
            private set
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        startForegroundCompat(buildNotification(true))

        try {
            val builder = Builder()
                .setSession("KEXE MASS 1.1")
                .setMtu(1500)
                .addAddress("10.88.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("10.88.0.1")

            try {
                builder.addAddress("fd00:10:88::2", 128)
                builder.addRoute("::", 0)
            } catch (_: Throwable) {
            }

            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Throwable) {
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
            val fd = pfd.detachFd()
            KexeBridge.onVpnEstablished(fd, null)
        } catch (t: Throwable) {
            KexeBridge.onVpnEstablished(-1, t.message ?: "Ошибка VpnService")
            stopTunnel()
        }

        return START_NOT_STICKY
    }

    fun updateNotification(active: Boolean) {
        if (!active) return
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(true))
    }

    fun stopTunnel() {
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
    }

    override fun onRevoke() {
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

        val text = if (active) "MASS 1.1 активен · TUN" else "MASS 1.1"
        return builder
            .setContentTitle("KEXE")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }
}