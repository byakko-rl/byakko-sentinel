package com.byakko.sentinel

import android.os.Bundle
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import org.json.JSONObject

class MainActivity : TauriActivity() {
  private var activeWebView: WebView? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    AndroidAuditBridge.collectAndWriteTelemetry(applicationContext)
    super.onCreate(savedInstanceState)

    onBackPressedDispatcher.addCallback(
      this,
      object : OnBackPressedCallback(true) {
        override fun handleOnBackPressed() {
          val wv = activeWebView
          if (wv == null) {
            moveTaskToBack(true)
            return
          }
          wv.evaluateJavascript(
            "(function(){try{return typeof window.__byakkoHandleBack==='function'?window.__byakkoHandleBack():false;}catch(e){return false;}})()"
          ) { result ->
            val handled = result?.trim()?.replace("\"", "") == "true"
            if (!handled) {
              runOnUiThread { moveTaskToBack(true) }
            }
          }
        }
      }
    )
  }

  override fun onResume() {
    super.onResume()
    AndroidAuditBridge.collectAndWriteTelemetry(applicationContext)
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    activeWebView = webView
    webView.addJavascriptInterface(ByakkoAndroidJsBridge(this), "ByakkoAndroid")
  }

  fun dispatchJsCallback(callbackId: String, jsonPayload: String) {
    val safeId = JSONObject.quote(callbackId)
      .replace("\u2028", "\\u2028")
      .replace("\u2029", "\\u2029")
    val safePayload = JSONObject.quote(jsonPayload)
      .replace("\u2028", "\\u2028")
      .replace("\u2029", "\\u2029")
    val script =
      "(function(){try{var c=window.__byakkoAndroidCallbacks;if(c&&typeof c[$safeId]==='function'){c[$safeId]($safePayload);}}catch(e){}})()"
    runOnUiThread {
      if (!isFinishing && !isDestroyed) {
        activeWebView?.evaluateJavascript(script, null)
      }
    }
  }
}
