package com.byakko.sentinel

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.UiModeManager
import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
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
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object AndroidAuditBridge {

    private const val LOG_FILE_NAME = "diagnostics.log"
    private const val MAX_LOG_BYTES = 512L * 1024L
    private const val TRIM_KEEP_BYTES = 256 * 1024
    private const val MAX_MESSAGE_CHARS = 1000
    private const val OPSTR_REQUEST_INSTALL_PACKAGES = "android:request_install_packages"
    private val logLock = Any()

    private val TRUSTED_APP_STORES = setOf(
        "com.android.vending",
        "com.huawei.appmarket",
        "com.hihonor.appmarket",
        "com.sec.android.app.samsungapps",
        "com.xiaomi.market",
        "com.heytap.market",
        "com.oppo.market",
        "ru.vk.store",
        "com.amazon.venezia",
    )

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
        var notifReadOk = false
        val rawNotifSetting: String? = try {
            val v = Settings.Secure.getString(cr, "enabled_notification_listeners")
            notifReadOk = true
            v
        } catch (t: Throwable) {
            logEvent(context, "WARN", "enabled_notification_listeners telemetry failed: ${describeError(t)}")
            null
        }
        val normalizedNotif = when {
            !notifReadOk -> null
            rawNotifSetting == null || rawNotifSetting.equals("null", ignoreCase = true) -> ""
            else -> rawNotifSetting
        }
        if (normalizedNotif != null) {
            root.put("enabledNotificationListeners", normalizedNotif)
            normalizedNotif.split(':').map { it.trim() }.filter { it.isNotEmpty() }.forEach { notifListeners.put(it) }
            root.put("notificationListenersChecked", true)
        } else {
            root.put("enabledNotificationListeners", JSONObject.NULL)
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

        // 5b. Active Device Admin components via DevicePolicyManager
        try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            if (dpm != null) {
                val admins = dpm.activeAdmins ?: emptyList()
                val adminArr = JSONArray()
                for (comp in admins) {
                    val flattened = comp.flattenToShortString()
                    if (!flattened.isNullOrBlank()) {
                        adminArr.put(flattened)
                    }
                }
                root.put("deviceAdminsChecked", true)
                root.put("deviceAdmins", adminArr)
            } else {
                root.put("deviceAdminsChecked", false)
            }
        } catch (t: Throwable) {
            root.put("deviceAdminsChecked", false)
            logEvent(context, "WARN", "DevicePolicyManager.activeAdmins telemetry failed: ${describeError(t)}")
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

        // 7. Visible user-installed apps, install sources & AppOps posture via PackageManager + AppOpsManager
        val unknownSourceInstallers = JSONArray()
        val overlayPackages = JSONArray()
        try {
            val pm = context.packageManager
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            val apps = pm.getInstalledApplications(0)
            val userAppInfos = apps
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
                .sortedBy { it.packageName }
            val userPkgs = userAppInfos.map { it.packageName }
            root.put("userAppsCount", userPkgs.size)
            val sample = JSONArray()
            userPkgs.take(20).forEach { sample.put(it) }
            root.put("userAppsSample", sample)

            val installersArr = JSONArray()
            val sideloadedArr = JSONArray()
            for (appInfo in userAppInfos) {
                val pkg = appInfo.packageName
                val installer: String? = try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val info = pm.getInstallSourceInfo(pkg)
                        info.installingPackageName ?: info.initiatingPackageName
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getInstallerPackageName(pkg)
                    }
                } catch (_: Throwable) {
                    null
                }
                val entry = JSONObject().apply {
                    put("packageName", pkg)
                    if (!installer.isNullOrBlank()) {
                        put("installer", installer)
                    }
                }
                installersArr.put(entry)
                if (!installer.isNullOrBlank() &&
                    installer !in TRUSTED_APP_STORES &&
                    pkg != context.packageName
                ) {
                    sideloadedArr.put(entry)
                }

                if (appOps != null && pkg !in TRUSTED_APP_STORES && pkg != context.packageName) {
                    if (isAppOpAllowed(appOps, OPSTR_REQUEST_INSTALL_PACKAGES, appInfo.uid, pkg)) {
                        unknownSourceInstallers.put(pkg)
                    }
                    if (isAppOpAllowed(appOps, AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, appInfo.uid, pkg)) {
                        overlayPackages.put(pkg)
                    }
                }
            }
            root.put("sideloadChecked", true)
            root.put("userAppInstallers", installersArr)
            root.put("sideloadedPackages", sideloadedArr)
        } catch (t: Throwable) {
            root.put("sideloadChecked", false)
            logEvent(context, "WARN", "PackageManager inventory failed: ${describeError(t)}")
        }
        root.put("unknownSourceInstallers", unknownSourceInstallers)
        root.put("overlayPackages", overlayPackages)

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

    private fun isAppOpAllowed(appOps: AppOpsManager, op: String, uid: Int, packageName: String): Boolean {
        return try {
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(op, uid, packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(op, uid, packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Throwable) {
            false
        }
    }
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
            "notifications" -> Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS
            "overlays" -> Settings.ACTION_MANAGE_OVERLAY_PERMISSION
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
                        "openSystemSettings($section) fell back: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
                    )
                    val fallbackIntents = buildList {
                        if (section == "overlays") {
                            add(
                                Intent(
                                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.fromParts("package", activity.packageName, null)
                                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }
                        add(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    }
                    var launched = false
                    for (fallback in fallbackIntents) {
                        try {
                            activity.startActivity(fallback)
                            launched = true
                            break
                        } catch (_: Throwable) {
                            // Try next fallback
                        }
                    }
                    if (!launched) {
                        AndroidAuditBridge.logEvent(
                            activity.applicationContext,
                            "ERROR",
                            "openSystemSettings($section) all fallbacks failed"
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

    @JavascriptInterface
    fun startUpdateCheck(currentVersion: String, callbackId: String) {
        val appCtx = activity.applicationContext
        Thread({
            val payload = performUpdateCheck(appCtx, currentVersion)
            activity.dispatchJsCallback(callbackId, payload.toString())
        }, "byakko-update-check").start()
    }

    @JavascriptInterface
    fun openExternalUrl(url: String): Boolean {
        val trimmed = url.trim()
        if (!isAllowedExternalUrl(trimmed)) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "WARN",
                "openExternalUrl rejected non-whitelisted URL"
            )
            return false
        }
        return try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(trimmed)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(intent)
            true
        } catch (e: ActivityNotFoundException) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "WARN",
                "openExternalUrl: no activity found for browser intent (${e.message ?: "ActivityNotFoundException"})"
            )
            false
        } catch (t: Throwable) {
            AndroidAuditBridge.logEvent(
                activity.applicationContext,
                "ERROR",
                "openExternalUrl failed: ${t.javaClass.simpleName}: ${t.message ?: "unknown"}"
            )
            false
        }
    }

    private fun isAllowedExternalUrl(url: String): Boolean {
        val matchesGithub = url.startsWith(ALLOWED_GITHUB_PREFIX)
        val matchesSite = url.startsWith(ALLOWED_SITE_PREFIX)
        if (!matchesGithub && !matchesSite) return false
        if (url.length > 512 || url.any { it.isWhitespace() || it.isISOControl() }) return false
        val uri = try {
            Uri.parse(url)
        } catch (_: Throwable) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        return (matchesGithub && uri.host.equals("github.com", ignoreCase = true)) ||
            (matchesSite && uri.host.equals("byakko-rl.github.io", ignoreCase = true))
    }

    private fun performUpdateCheck(context: Context, currentVersion: String): JSONObject {
        val result = JSONObject()
        try {
            val body = fetchHttpsTextWithRedirects(LATEST_MANIFEST_URL, currentVersion)
            val manifest = JSONObject(body)
            val rawRemoteVersion = manifest.optString("version", "").trim()
            if (rawRemoteVersion.isEmpty()) {
                throw IllegalStateException("Manifest is missing version field")
            }
            val cleanRemoteVersion = rawRemoteVersion.removePrefix("v").removePrefix("V")
            val remoteSemVer = parseSemVer(cleanRemoteVersion)
                ?: throw IllegalStateException("Invalid remote SemVer: $rawRemoteVersion")
            val currentSemVer = parseSemVer(currentVersion)
                ?: throw IllegalStateException("Invalid current SemVer: $currentVersion")

            if (compareSemVer(remoteSemVer, currentSemVer) > 0) {
                val notes = manifest.optString("notes", "").trim()
                val downloadUrl = "${ALLOWED_GITHUB_PREFIX}releases/tag/v$cleanRemoteVersion"
                result.put("status", "available")
                result.put("version", cleanRemoteVersion)
                result.put("notes", notes)
                result.put("downloadUrl", downloadUrl)
            } else {
                result.put("status", "up_to_date")
                result.put("version", cleanRemoteVersion)
            }
        } catch (t: Throwable) {
            val detail = "${t.javaClass.simpleName}: ${t.message ?: "unknown error"}"
            AndroidAuditBridge.logEvent(context, "WARN", "startUpdateCheck failed: $detail")
            result.put("status", "error")
            result.put("error", t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName)
        }
        return result
    }

    private fun fetchHttpsTextWithRedirects(initialUrl: String, currentVersion: String): String {
        var currentUrl = URL(initialUrl)
        for (hop in 0..MAX_REDIRECTS) {
            if (!currentUrl.protocol.equals("https", ignoreCase = true)) {
                throw SecurityException("Non-HTTPS redirect blocked")
            }
            val conn = (currentUrl.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = HTTP_TIMEOUT_MS
                readTimeout = HTTP_TIMEOUT_MS
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "ByakkoSentinel-Android/$currentVersion")
            }
            try {
                val code = conn.responseCode
                if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                    code == HttpURLConnection.HTTP_MOVED_TEMP ||
                    code == HttpURLConnection.HTTP_SEE_OTHER ||
                    code == 307 ||
                    code == 308
                ) {
                    val location = conn.getHeaderField("Location")
                        ?: throw IllegalStateException("HTTP $code without Location header")
                    if (hop == MAX_REDIRECTS) {
                        throw IllegalStateException("Too many redirects")
                    }
                    currentUrl = URL(currentUrl, location)
                    continue
                }
                if (code != HttpURLConnection.HTTP_OK) {
                    throw IllegalStateException("HTTP $code")
                }
                conn.inputStream.use { input ->
                    val buffer = ByteArrayOutputStream()
                    val chunk = ByteArray(4096)
                    var total = 0
                    while (true) {
                        val read = input.read(chunk)
                        if (read == -1) break
                        total += read
                        if (total > MAX_MANIFEST_BYTES) {
                            throw IllegalStateException("Update manifest exceeds size limit")
                        }
                        buffer.write(chunk, 0, read)
                    }
                    return buffer.toString(Charsets.UTF_8.name())
                }
            } finally {
                conn.disconnect()
            }
        }
        throw IllegalStateException("Failed to resolve update manifest")
    }

    private fun parseSemVer(raw: String): IntArray? {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V")
        val core = cleaned.substringBefore('-').substringBefore('+')
        val parts = core.split('.')
        if (parts.isEmpty() || parts.size > 3) return null
        val major = parts.getOrNull(0)?.toIntOrNull() ?: return null
        val minor = parts.getOrNull(1)?.toIntOrNull() ?: 0
        val patch = parts.getOrNull(2)?.toIntOrNull() ?: 0
        if (major < 0 || minor < 0 || patch < 0) return null
        return intArrayOf(major, minor, patch)
    }

    private fun compareSemVer(a: IntArray, b: IntArray): Int {
        for (i in 0 until 3) {
            if (a[i] != b[i]) return a[i].compareTo(b[i])
        }
        return 0
    }

    companion object {
        private const val ALLOWED_GITHUB_PREFIX = "https://github.com/byakko-rl/byakko-sentinel/"
        private const val ALLOWED_SITE_PREFIX = "https://byakko-rl.github.io/"
        private const val LATEST_MANIFEST_URL =
            "https://github.com/byakko-rl/byakko-sentinel/releases/latest/download/latest.json"
        private const val HTTP_TIMEOUT_MS = 8_000
        private const val MAX_REDIRECTS = 5
        private const val MAX_MANIFEST_BYTES = 256 * 1024
    }
}
