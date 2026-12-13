package io.kolorite.kexe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import mobile.Mobile

class KexeBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != "android.intent.action.QUICKBOOT_POWERON") {
            return
        }
        if (!KexeBridge.isAutoStartEnabled(context)) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        val pending = goAsync()
        Thread {
            try {
                KexeBridge.ensureStarted(context.applicationContext)
                if (!Mobile.isActive()) {
                    Mobile.toggle()
                }
            } catch (_: Throwable) {
            } finally {
                try {
                    pending.finish()
                } catch (_: Throwable) {
                }
            }
        }.start()
    }
}