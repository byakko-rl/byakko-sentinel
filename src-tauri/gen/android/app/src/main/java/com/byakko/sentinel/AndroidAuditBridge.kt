package com.byakko.sentinel

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.app.UiModeManager
import android.app.admin.DevicePolicyManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object AndroidAuditBridge {

    private const val LOG_FILE_NAME = "diagnostics.log"
    private const val MAX_LOG_BYTES = 512L * 1024L
    private const val TRIM_KEEP_BYTES = 256 * 1024
    private const val MAX_MESSAGE_CHARS = 1000
    private val logLock = Any()

    private fun appDataDir(context: Context): File {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            context.dataDir
        } else {
            File(context.applicationInfo.dataDir)
        }
    }

    fun logEvent(context: Context, level: String, message: String) {
        try {
            val cleanLevel = when (level.trim().uppercase(Locale.US)) {
                "ERROR" -> "ERROR"
                "WARN", "WARNING" -> "WARN"
                else -> "INFO"
            }
            val cleaned = buildString(message.length.coerceAtMost(MAX_MESSAGE_CHARS)) {
                var count = 0
                for (ch in message) {
                    if (count >= MAX_MESSAGE_CHARS) break
                    append(
                        when {
                            ch == '\r' || ch == '\n' || ch == '\t' || ch.isISOControl() -> ' '
                            else -> ch
                        }
                    )
                    count++
                }
            }.trim()
            val suffix = if (message.length > MAX_MESSAGE_CHARS) " [truncated]" else ""
            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            val ts = sdf.format(Date())
            val line = "[$ts] [$cleanLevel] [android-bridge] $cleaned$suffix\n"

            synchronized(logLock) {
                val logFile = File(appDataDir(context), LOG_FILE_NAME)
                if (logFile.exists() && logFile.length() + line.toByteArray(Charsets.UTF_8).size > MAX_LOG_BYTES) {
                    val data = logFile.readBytes()
                    if (data.size > TRIM_KEEP_BYTES) {
                        val startOffset = data.size - TRIM_KEEP_BYTES
                        var newlineIdx = -1
                        for (i in startOffset until data.size) {
                            if (data[i] == '\n'.code.toByte()) {
                                newlineIdx = i + 1
                                break
                            }
                        }
                        val keepFrom = if (newlineIdx in startOffset until data.size) newlineIdx else startOffset
                        logFile.writeBytes(data.copyOfRange(keepFrom, data.size))
                    }
                }
                logFile.appendText(line, Charsets.UTF_8)
            }
        } catch (_: Throwable) {
            // Diagnostics logging must never disrupt audit or UI flows
        }
    }

    private fun describeError(t: Throwable): String {
        val msg = t.message?.takeIf { it.isNotBlank() }
        return if (msg != null) "${t.javaClass.simpleName}: $msg" else t.javaClass.simpleName
    }

    fun collectAndWriteTelemetry(context: Context): String {
        val root = JSONObject()

        // 1. OS & Device Identity (no shell/getprop needed)
        root.put("androidRelease", Build.VERSION.RELEASE ?: "unknown")
        root.put("sdkInt", Build.VERSION.SDK_INT)
        root.put("securityPatch", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "")
        root.put("manufacturer", Build.MANUFACTURER ?: "")
        root.put("model", Build.MODEL ?: "")
        root.put("buildType", Build.TYPE ?: "")
        root.put("buildTags", Build.TAGS ?: "")

        val uiMode = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        val isTv = (uiMode?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION) ||
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)
        root.put("isTv", isTv)

        // 2. Network: VPN, Private DNS, HTTP Proxy via ConnectivityManager + Settings.Global
        var vpnActive = false
        val vpnInterfaces = JSONArray()
        var privateDnsActive: Boolean? = null
        var privateDnsServer: String? = null
        var activeHttpProxy: String? = null

        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                @Suppress("DEPRECATION")
                val networks = cm.allNetworks
                for (net in networks) {
                    val caps = cm.getNetworkCapabilities(net)
                    val lp = cm.getLinkProperties(net)
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        vpnActive = true
                        val iface = lp?.interfaceName
                        if (!iface.isNullOrBlank()) {
                            vpnInterfaces.put(iface)
                        }
                    }
                }
                val activeNet = cm.activeNetwork
                if (activeNet != null) {
                    val lp = cm.getLinkProperties(activeNet)
                    if (lp != null) {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            privateDnsActive = lp.isPrivateDnsActive
                            privateDnsServer = lp.privateDnsServerName
                        }
                        val proxyInfo = lp.httpProxy
                        if (proxyInfo != null && !proxyInfo.host.isNullOrBlank() && proxyInfo.port > 0) {
                            activeHttpProxy = "${proxyInfo.host}:${proxyInfo.port}"
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            logEvent(context, "WARN", "ConnectivityManager telemetry failed: ${describeError(t)}")
        }

        val cr = context.contentResolver
        val privateDnsMode = safeGlobalString(cr, "private_dns_mode")
        val privateDnsSpecifier = safeGlobalString(cr, "private_dns_specifier")
        val globalHttpProxy = safeGlobalString(cr, "http_proxy")
            ?: safeGlobalString(cr, "global_http_proxy_host")

        root.put("vpnActive", vpnActive)
        root.put("vpnInterfaces", vpnInterfaces)
        if (privateDnsActive != null) root.put("privateDnsActive", privateDnsActive)
        if (!privateDnsServer.isNullOrBlank()) root.put("privateDnsServer", privateDnsServer)
        if (!privateDnsMode.isNullOrBlank()) root.put("privateDnsMode", privateDnsMode)
        if (!privateDnsSpecifier.isNullOrBlank()) root.put("privateDnsSpecifier", privateDnsSpecifier)
        val effectiveProxy = activeHttpProxy ?: globalHttpProxy
        if (!effectiveProxy.isNullOrBlank()) root.put("httpProxy", effectiveProxy)

        // 3. Remote Debugging & Developer Options via Settings.Global
        root.put("adbEnabled", safeGlobalInt(cr, Settings.Global.ADB_ENABLED))
        root.put("adbWifiEnabled", safeGlobalInt(cr, "adb_wifi_enabled"))
        root.put("devOptionsEnabled", safeGlobalInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED))

        // 4. Accessibility Services & Notification Listeners via AccessibilityManager + Settings.Secure
        val accList = JSONArray()
        var accChecked = false
        try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            if (am != null) {
                accChecked = true
                val enabled = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                for (svc in enabled) {
                    val id = svc.id ?: svc.resolveInfo?.serviceInfo?.packageName
                    if (!id.isNullOrBlank()) {
                        accList.put(id)
                    }
                }
            }
        } catch (t: Throwable) {
            logEvent(context, "WARN", "AccessibilityManager telemetry failed: ${describeError(t)}")
        }
        if (!accChecked) {
            val rawAcc = safeSecureString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            if (rawAcc != null) {
                accChecked = true
                rawAcc.split(':').map { it.trim() }.filter { it.isNotEmpty() }.forEach { accList.put(it) }
            }
        }
        root.put("accessibilityChecked", accChecked)
        root.put("accessibilityServices", accList)

        val notifListeners = JSONArray()
        val rawNotif = safeSecureString(cr, "enabled_notification_listeners")
        if (rawNotif != null) {
            rawNotif.split(':').map { it.trim() }.filter { it.isNotEmpty() }.forEach { notifListeners.put(it) }
            root.put("notificationListenersChecked", true)
        } else {
            root.put("notificationListenersChecked", false)
        }
        root.put("notificationListeners", notifListeners)

        // 5. Device Lock Screen & Encryption via KeyguardManager + DevicePolicyManager
        try {
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            if (km != null) {
                root.put("deviceSecure", km.isDeviceSecure)
            }
        } catch (t: Throwable) {
            logEvent(context, "WARN", "KeyguardManager telemetry failed: ${describeError(t)}")
        }

        try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            if (dpm != null) {
                val encStr = when (dpm.storageEncryptionStatus) {
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY,
                    DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> "encrypted"
                    DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE -> "unencrypted"
                    DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED -> "unsupported"
                    else -> "unknown"
                }
                root.put("dpmEncryptionStatus", encStr)
            }
        } catch (t: Throwable) {
            logEvent(context, "WARN", "DevicePolicyManager telemetry failed: ${describeError(t)}")
        }

        // 6. Play Protect / Package Verifier, GMS presence & Unknown Sources
        root.put("packageVerifierEnabled", safeGlobalInt(cr, "package_verifier_enable"))
        root.put("adbVerifyEnabled", safeGlobalInt(cr, "verifier_verify_adb_installs"))
        @Suppress("DEPRECATION")
        root.put("unknownSourcesLegacy", safeSecureInt(cr, Settings.Secure.INSTALL_NON_MARKET_APPS))

        val hasGms: Boolean? = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    "com.google.android.gms",
                    PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo("com.google.android.gms", 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        } catch (t: Throwable) {
            logEvent(context, "WARN", "GMS package check failed: ${describeError(t)}")
            null
        }
        if (hasGms != null) root.put("hasGms", hasGms)

        // 7. Visible user-installed apps via PackageManager
        try {
            val pm = context.packageManager
            val apps = pm.getInstalledApplications(0)
            val userPkgs = apps
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
                .map { it.packageName }
                .sorted()
            root.put("userAppsCount", userPkgs.size)
            val sample = JSONArray()
            userPkgs.take(20).forEach { sample.put(it) }
            root.put("userAppsSample", sample)
        } catch (t: Throwable) {
            logEvent(context, "WARN", "PackageManager inventory failed: ${describeError(t)}")
        }

        val jsonText = root.toString()
        try {
            val dataDir = appDataDir(context)
            val tmp = File(dataDir, "android_telemetry.json.tmp")
            val dst = File(dataDir, "android_telemetry.json")
            tmp.writeText(jsonText, Charsets.UTF_8)
            tmp.renameTo(dst)
        } catch (t: Throwable) {
            logEvent(context, "ERROR", "Failed to write android_telemetry.json: ${describeError(t)}")
        }

        return jsonText
    }

    private fun safeGlobalString(cr: android.content.ContentResolver, key: String): String? =
        try { Settings.Global.getString(cr, key)?.takeIf { it.isNotBlank() && !it.equals("null", true) } } catch (_: Throwable) { null }

    private fun safeSecureString(cr: android.content.ContentResolver, key: String): String? =
        try { Settings.Secure.getString(cr, key)?.takeIf { it.isNotBlank() && !it.equals("null", true) } } catch (_: Throwable) { null }

    private fun safeGlobalInt(cr: android.content.ContentResolver, key: String): Int =
        try { Settings.Global.getInt(cr, key, -1) } catch (_: Throwable) { -1 }

    private fun safeSecureInt(cr: android.content.ContentResolver, key: String): Int =
        try { Settings.Secure.getInt(cr, key, -1) } catch (_: Throwable) { -1 }
}

class ByakkoAndroidJsBridge(private val activity: MainActivity) {

    @JavascriptInterface
    fun refreshTelemetry(): String {
        return AndroidAuditBridge.collectAndWriteTelemetry(activity.applicationContext)
    }

    @JavascriptInterface
    fun saveReportToDownloads(fileName: String, mimeType: String, content: String): String {
        val res = JSONObject()
        try {
            val safeName = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                    put(MediaStore.Downloads.MIME_TYPE, mimeType)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/Byakko Sentinel")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val resolver = activity.contentResolver
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("MediaStore returned null URI")
                resolver.openOutputStream(uri)?.use { out ->
                    out.write(content.toByteArray(Charsets.UTF_8))
                    out.flush()
                } ?: throw IllegalStateException("Failed to open output stream")
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
                res.put("ok", true)
                res.put("path", "Downloads/Byakko Sentinel/$safeName")
            } else {
                @Suppress("DEPRECATION")
                val dir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "Byakko Sentinel"
                )
                dir.mkdirs()
                val outFile = File(dir, safeName)
                outFile.writeText(content, Charsets.UTF_8)
                res.put("ok", true)
                res.put("path", outFile.absolutePath)
            }
        } catch (t: Throwable) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "ERROR",
                "saveReportToDownloads(${fileName.take(80)}) failed: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
            )
            res.put("ok", false)
            res.put("error", t.message ?: t.toString())
        }
        return res.toString()
    }

    @JavascriptInterface
    fun shareReport(fileName: String, mimeType: String, content: String): String {
        val res = JSONObject()
        try {
            val safeName = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            val exportDir = File(activity.cacheDir, "exports")
            exportDir.mkdirs()
            val outFile = File(exportDir, safeName)
            outFile.writeText(content, Charsets.UTF_8)

            val uri = FileProvider.getUriForFile(
                activity,
                "${activity.packageName}.fileprovider",
                outFile
            )
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, safeName)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val chooser = Intent.createChooser(sendIntent, safeName)
            activity.runOnUiThread {
                activity.startActivity(chooser)
            }
            res.put("ok", true)
            res.put("path", outFile.absolutePath)
        } catch (t: Throwable) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "ERROR",
                "shareReport(${fileName.take(80)}) failed: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
            )
            res.put("ok", false)
            res.put("error", t.message ?: t.toString())
        }
        return res.toString()
    }

    @JavascriptInterface
    fun openSystemSettings(section: String): Boolean {
        val action = when (section) {
            "developer" -> Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            "accessibility" -> Settings.ACTION_ACCESSIBILITY_SETTINGS
            "security" -> Settings.ACTION_SECURITY_SETTINGS
            "network" -> Settings.ACTION_WIRELESS_SETTINGS
            "apps" -> Settings.ACTION_APPLICATION_SETTINGS
            "notifications" -> "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS"
            else -> Settings.ACTION_SETTINGS
        }
        return try {
            val intent = Intent(action).apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
            activity.runOnUiThread {
                try {
                    activity.startActivity(intent)
                } catch (t: Throwable) {
                    AndroidAuditBridge.logEvent(
                        activity.applicationContext,
                        "WARN",
                        "openSystemSettings($section) fell back to ACTION_SETTINGS: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
                    )
                    try {
                        activity.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    } catch (fallbackErr: Throwable) {
                        AndroidAuditBridge.logEvent(
                            activity.applicationContext,
                            "ERROR",
                            "openSystemSettings($section) fallback failed: ${fallbackErr.javaClass.simpleName}: ${fallbackErr.message ?: "unknown"}"
                        )
                    }
                }
            }
            true
        } catch (t: Throwable) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "ERROR",
                "openSystemSettings($section) failed: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
            )
            false
        }
    }
}
