package io.kolorite.kexe

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import mobile.Mobile
import java.util.concurrent.atomic.AtomicBoolean

class KexeTileService : TileService() {

    companion object {
        private val toggling = AtomicBoolean(false)

        fun requestUpdate(context: Context) {
            try {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, KexeTileService::class.java)
                )
            } catch (_: Throwable) {
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        refreshTile(toggling.get())
    }

    override fun onClick() {
        super.onClick()
        if (VpnService.prepare(this) != null) {
            openMainActivity()
            return
        }
        if (!toggling.compareAndSet(false, true)) {
            return
        }
        refreshTile(true)
        Thread {
            try {
                KexeBridge.ensureStarted(applicationContext)
                Mobile.toggle()
            } catch (_: Throwable) {
            } finally {
                toggling.set(false)
                refreshTile(false)
            }
        }.start()
    }

    private fun openMainActivity() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    2001,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (_: Throwable) {
        }
    }

    private fun refreshTile(busy: Boolean) {
        val tile = qsTile ?: return
        val active = try {
            Mobile.isActive()
        } catch (_: Throwable) {
            KexeVpnService.instance != null
        }
        tile.label = "KEXE"
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                busy -> "..."
                active -> "MASS 2.5 Asymmetric"
                else -> if (KexeBridge.systemLang() == "ru") "Отключено" else "Off"
            }
        }
        try {
            tile.updateTile()
        } catch (_: Throwable) {
        }
    }
}