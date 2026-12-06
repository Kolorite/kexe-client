package io.kolorite.kexe

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout

class MainActivity : Activity() {

    companion object {
        private const val REQ_VPN_PERM = 1001
        private const val REQ_FILE_CHOOSER = 1002
        private const val REQ_POST_NOTIF = 1003
    }

    private lateinit var rootContainer: FrameLayout
    private lateinit var webView: WebView
    private var filePathCallback: ValueCallback<Array<Uri>>? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        KexeBridge.attachActivity(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_POST_NOTIF)
            }
        }

        rootContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0B0B0C"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#0B0B0C"))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.setSupportZoom(false)
            overScrollMode = View.OVER_SCROLL_NEVER

            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val host = request?.url?.host ?: return false
                    return host != "127.0.0.1" && host != "localhost"
                }
            }

            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    callback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?
                ): Boolean {
                    filePathCallback?.onReceiveValue(null)
                    filePathCallback = callback
                    val pickIntent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "*/*"
                    }
                    try {
                        @Suppress("DEPRECATION")
                        startActivityForResult(pickIntent, REQ_FILE_CHOOSER)
                    } catch (_: Throwable) {
                        filePathCallback = null
                        return false
                    }
                    return true
                }
            }
        }

        rootContainer.addView(webView)
        setContentView(rootContainer)
        applySystemBarsInsets()

        Thread {
            try {
                val url = KexeBridge.ensureStarted(applicationContext)
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        webView.loadUrl(url)
                    }
                }
            } catch (t: Throwable) {
                val msg = (t.message ?: "Core startup failed").replace("<", "&lt;")
                runOnUiThread {
                    webView.loadData(
                        "<html><body style='background:#0b0b0c;color:#f87171;font-family:monospace;padding:24px;'>KEXE core error:<br>$msg</body></html>",
                        "text/html; charset=utf-8",
                        "utf-8"
                    )
                }
            }
        }.start()
    }

    private fun applySystemBarsInsets() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.setSystemBarsAppearance(
                0,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            )
            rootContainer.setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        } else {
            @Suppress("DEPRECATION")
            rootContainer.setOnApplyWindowInsetsListener { v, insets ->
                v.setPadding(
                    insets.systemWindowInsetLeft,
                    insets.systemWindowInsetTop,
                    insets.systemWindowInsetRight,
                    insets.systemWindowInsetBottom
                )
                insets
            }
        }
    }

    fun requestVpnPermission(intent: Intent) {
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_VPN_PERM)
    }

    @Deprecated("Using Activity API without AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_VPN_PERM -> KexeBridge.onVpnPermissionResult(resultCode == RESULT_OK)
            REQ_FILE_CHOOSER -> {
                val uri = if (resultCode == RESULT_OK) data?.data else null
                filePathCallback?.onReceiveValue(if (uri != null) arrayOf(uri) else null)
                filePathCallback = null
            }
        }
    }

    override fun onResume() {
        super.onResume()
        KexeBridge.attachActivity(this)
    }

    @Deprecated("Using Activity API without AndroidX")
    override fun onBackPressed() {
        moveTaskToBack(true)
    }

    override fun onDestroy() {
        KexeBridge.detachActivity(this)
        super.onDestroy()
    }
}