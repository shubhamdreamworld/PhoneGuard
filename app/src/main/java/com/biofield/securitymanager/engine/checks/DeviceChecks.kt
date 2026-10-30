package com.biofield.securitymanager.engine.checks

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.Evidence
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.model.HarmCategory
import com.biofield.securitymanager.model.Severity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton

/** One device-level check. Implementations must never throw: anything unreadable becomes UNAVAILABLE. */
interface DeviceCheck {
    val id: String
    val harm: HarmCategory
    suspend fun run(): CheckResult
}

/** Hidden AppOps string for "install unknown apps"; not exposed as a public constant on AppOpsManager. */
const val OPSTR_REQUEST_INSTALL_PACKAGES = "android:request_install_packages"

object CheckIds {
    const val SCREEN_LOCK = "screen_lock"
    const val SECURITY_PATCH = "security_patch"
    const val OS_VERSION = "os_version"
    const val DEVELOPER_OPTIONS = "developer_options"
    const val USB_DEBUGGING = "usb_debugging"
    const val UNKNOWN_SOURCES = "unknown_sources"
    const val STORAGE_ENCRYPTION = "storage_encryption"
    const val ACCESSIBILITY_SERVICES = "accessibility_services"
    const val DEVICE_ADMINS = "device_admins"
    const val NOTIFICATION_LISTENERS = "notification_listeners"
    const val OVERLAY_APPS = "overlay_apps"
    const val ROOT = "root"
    const val PLAY_PROTECT = "play_protect"
    const val LOCK_SCREEN_NOTIFICATIONS = "lock_screen_notifications"
    // App-level check ids (produced by the scan pipeline, not by DeviceCheck instances)
    const val APP_TRIAGE = "app_triage"
    const val APP_SIGNATURE = "app_signature"
    const val APP_STALKERWARE = "app_stalkerware"
    const val APP_TRACKERS = "app_trackers"
    const val DB_FRESHNESS = "db_freshness"
}

/** Shared helpers for reading settings safely. */
class CheckEnv(val context: Context) {
    val pm: PackageManager get() = context.packageManager

    fun isSystemPackage(pkg: String): Boolean = try {
        (pm.getApplicationInfo(pkg, 0).flags and ApplicationInfo.FLAG_SYSTEM) != 0
    } catch (_: Exception) {
        false
    }

    fun label(pkg: String): String = try { pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString() } catch (_: Exception) { pkg }

    fun globalInt(name: String): Int? = try { Settings.Global.getInt(context.contentResolver, name) } catch (_: Exception) { null }
    fun secureInt(name: String): Int? = try { Settings.Secure.getInt(context.contentResolver, name) } catch (_: Exception) { null }
    fun secureString(name: String): String? = try { Settings.Secure.getString(context.contentResolver, name) } catch (_: Exception) { null }

    /** Non-system user apps only (what the user can act on). */
    fun userApps(): List<ApplicationInfo> = try {
        pm.getInstalledApplications(0).filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != context.packageName }
    } catch (_: Exception) {
        emptyList()
    }

    fun appOpAllowed(op: String, ai: ApplicationInfo): Boolean? = try {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) appOps.unsafeCheckOpNoThrow(op, ai.uid, ai.packageName)
        else @Suppress("DEPRECATION") appOps.checkOpNoThrow(op, ai.uid, ai.packageName)
        when (mode) {
            AppOpsManager.MODE_ALLOWED -> true
            AppOpsManager.MODE_DEFAULT -> null // decided by the manifest permission
            else -> false
        }
    } catch (_: Exception) {
        null
    }
}

private fun unavailable(id: String, harm: HarmCategory, reason: String, fix: FixAction? = null) = CheckResult(
    checkId = id, status = CheckStatus.UNAVAILABLE, severity = Severity.INFO, harm = harm,
    evidence = listOf(Evidence("reason", reason)), fixAction = fix,
)

private fun pass(id: String, harm: HarmCategory, evidence: List<Evidence>, confidence: Float? = null) = CheckResult(
    checkId = id, status = CheckStatus.PASS, severity = Severity.INFO, harm = harm, evidence = evidence, confidence = confidence,
)

private fun attention(id: String, harm: HarmCategory, severity: Severity, evidence: List<Evidence>, fix: FixAction?, confidence: Float? = null) = CheckResult(
    checkId = id, status = CheckStatus.ATTENTION, severity = severity, harm = harm, evidence = evidence, fixAction = fix, confidence = confidence,
)

class ScreenLockCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.SCREEN_LOCK
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult = try {
        val km = env.context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val secure = km.isDeviceSecure
        val ev = listOf(Evidence("KeyguardManager.isDeviceSecure", secure.toString(), "KeyguardManager"))
        if (secure) pass(id, harm, ev) else attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_SECURITY_SETTINGS))
    } catch (e: Exception) {
        unavailable(id, harm, e.javaClass.simpleName)
    }
}

class SecurityPatchCheck : DeviceCheck {
    override val id = CheckIds.SECURITY_PATCH
    override val harm = HarmCategory.DEVICE
    override suspend fun run(): CheckResult {
        val patch = Build.VERSION.SECURITY_PATCH
        val age = SecurityPatchAge.ageDays(patch)
        val ev = listOf(
            Evidence("Build.VERSION.SECURITY_PATCH", patch ?: "", "Build"),
            Evidence("age_days", age?.toString() ?: "?"),
        )
        val fix = FixAction.OpenSettings("android.settings.SYSTEM_UPDATE_SETTINGS")
        return when (SecurityPatchAge.level(age)) {
            SecurityPatchAge.Level.OK -> pass(id, harm, ev)
            SecurityPatchAge.Level.ATTENTION -> attention(id, harm, Severity.LOW, ev, fix)
            SecurityPatchAge.Level.CRITICAL -> attention(id, harm, Severity.HIGH, ev, fix)
            SecurityPatchAge.Level.UNKNOWN -> unavailable(id, harm, "SECURITY_PATCH not parseable: '$patch'", fix)
        }
    }
}

class OsVersionCheck : DeviceCheck {
    override val id = CheckIds.OS_VERSION
    override val harm = HarmCategory.DEVICE
    override suspend fun run(): CheckResult {
        val ev = listOf(
            Evidence("Android", Build.VERSION.RELEASE ?: "?", "Build"),
            Evidence("API level", Build.VERSION.SDK_INT.toString()),
            Evidence("Device", "${Build.MANUFACTURER} ${Build.MODEL}"),
        )
        // Android 10 and older no longer receive monthly security bulletins.
        return if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) attention(id, harm, Severity.LOW, ev, FixAction.OpenSettings("android.settings.SYSTEM_UPDATE_SETTINGS"))
        else pass(id, harm, ev)
    }
}

class DeveloperOptionsCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.DEVELOPER_OPTIONS
    override val harm = HarmCategory.DEVICE
    override suspend fun run(): CheckResult {
        val v = env.globalInt(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) ?: return unavailable(id, harm, "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED unreadable")
        val ev = listOf(Evidence("DEVELOPMENT_SETTINGS_ENABLED", v.toString(), "Settings.Global"))
        return if (v == 0) pass(id, harm, ev) else attention(id, harm, Severity.LOW, ev, FixAction.OpenSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
    }
}

class UsbDebuggingCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.USB_DEBUGGING
    override val harm = HarmCategory.DEVICE
    override suspend fun run(): CheckResult {
        val v = env.globalInt(Settings.Global.ADB_ENABLED) ?: return unavailable(id, harm, "Settings.Global.ADB_ENABLED unreadable")
        val ev = listOf(Evidence("ADB_ENABLED", v.toString(), "Settings.Global"))
        return if (v == 0) pass(id, harm, ev) else attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
    }
}

class UnknownSourcesCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.UNKNOWN_SOURCES
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult = withContext(Dispatchers.IO) {
        val apps = env.userApps()
        var unreadable = 0
        val allowed = mutableListOf<ApplicationInfo>()
        for (ai in apps) {
            val requests = try {
                env.pm.getPackageInfo(ai.packageName, PackageManager.GET_PERMISSIONS).requestedPermissions?.contains("android.permission.REQUEST_INSTALL_PACKAGES") == true
            } catch (_: Exception) { false }
            if (!requests) continue
            when (env.appOpAllowed(OPSTR_REQUEST_INSTALL_PACKAGES, ai)) {
                true -> allowed += ai
                null -> unreadable++
                false -> {}
            }
        }
        val ev = allowed.map { Evidence(env.label(it.packageName), it.packageName, "AppOpsManager") }
        if (allowed.isEmpty() && unreadable > 0) return@withContext unavailable(id, harm, "AppOps state unreadable for $unreadable app(s)", FixAction.OpenSettings(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
        if (allowed.isEmpty()) pass(id, harm, listOf(Evidence("apps_allowed", "0")))
        else attention(id, harm, Severity.LOW, ev, FixAction.OpenSettings(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, allowed.first().packageName))
    }
}

class StorageEncryptionCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.STORAGE_ENCRYPTION
    override val harm = HarmCategory.PRIVACY
    override suspend fun run(): CheckResult = try {
        val dpm = env.context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val status = dpm.storageEncryptionStatus
        val ev = listOf(Evidence("storageEncryptionStatus", status.toString(), "DevicePolicyManager"))
        when (status) {
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER,
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY -> pass(id, harm, ev)
            DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED -> unavailable(id, harm, "ENCRYPTION_STATUS_UNSUPPORTED")
            else -> attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_SECURITY_SETTINGS))
        }
    } catch (e: Exception) {
        unavailable(id, harm, e.javaClass.simpleName)
    }
}

class AccessibilityServicesCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.ACCESSIBILITY_SERVICES
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult {
        val raw = env.secureString(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            ?: return if (env.secureInt(Settings.Secure.ACCESSIBILITY_ENABLED) == null) unavailable(id, harm, "ENABLED_ACCESSIBILITY_SERVICES unreadable", FixAction.OpenSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            else pass(id, harm, listOf(Evidence("enabled_services", "0", "Settings.Secure")))
        val components = raw.split(':').filter { it.isNotBlank() }.mapNotNull { ComponentName.unflattenFromString(it) }
        val nonSystem = components.filter { !env.isSystemPackage(it.packageName) }
        val ev = nonSystem.map { Evidence(env.label(it.packageName), it.flattenToShortString(), "Settings.Secure") }
        return if (nonSystem.isEmpty()) pass(id, harm, listOf(Evidence("enabled_services", components.size.toString(), "Settings.Secure")))
        else attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS))
    }
}

class DeviceAdminsCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.DEVICE_ADMINS
    override val harm = HarmCategory.DEVICE
    override suspend fun run(): CheckResult = try {
        val dpm = env.context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admins = dpm.activeAdmins.orEmpty()
        val nonSystem = admins.filter { !env.isSystemPackage(it.packageName) }
        val ev = nonSystem.map { Evidence(env.label(it.packageName), it.flattenToShortString(), "DevicePolicyManager") }
        if (nonSystem.isEmpty()) pass(id, harm, listOf(Evidence("active_admins", admins.size.toString(), "DevicePolicyManager")))
        else attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_SECURITY_SETTINGS))
    } catch (e: Exception) {
        unavailable(id, harm, e.javaClass.simpleName)
    }
}

class NotificationListenersCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.NOTIFICATION_LISTENERS
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult {
        val raw = env.secureString("enabled_notification_listeners")
            ?: return unavailable(id, harm, "enabled_notification_listeners unreadable", FixAction.OpenSettings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        val components = raw.split(':').filter { it.isNotBlank() }.mapNotNull { ComponentName.unflattenFromString(it) }
        val nonSystem = components.filter { !env.isSystemPackage(it.packageName) && it.packageName != env.context.packageName }
        val ev = nonSystem.map { Evidence(env.label(it.packageName), it.flattenToShortString(), "Settings.Secure") }
        return if (nonSystem.isEmpty()) pass(id, harm, listOf(Evidence("enabled_listeners", components.size.toString(), "Settings.Secure")))
        else attention(id, harm, Severity.HIGH, ev, FixAction.OpenSettings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
    }
}

class OverlayAppsCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.OVERLAY_APPS
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult = withContext(Dispatchers.IO) {
        val apps = env.userApps()
        var unreadable = 0
        val allowed = mutableListOf<ApplicationInfo>()
        for (ai in apps) {
            val requests = try {
                env.pm.getPackageInfo(ai.packageName, PackageManager.GET_PERMISSIONS).requestedPermissions?.contains("android.permission.SYSTEM_ALERT_WINDOW") == true
            } catch (_: Exception) { false }
            if (!requests) continue
            when (env.appOpAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai)) {
                true -> allowed += ai
                null -> if (env.pm.checkPermission("android.permission.SYSTEM_ALERT_WINDOW", ai.packageName) == PackageManager.PERMISSION_GRANTED) allowed += ai else unreadable++
                false -> {}
            }
        }
        val ev = allowed.map { Evidence(env.label(it.packageName), it.packageName, "AppOpsManager") }
        if (allowed.isEmpty() && unreadable > 0) return@withContext unavailable(id, harm, "AppOps state unreadable for $unreadable app(s)", FixAction.OpenSettings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
        if (allowed.isEmpty()) pass(id, harm, listOf(Evidence("apps_allowed", "0")))
        else attention(id, harm, Severity.LOW, ev, FixAction.OpenSettings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, allowed.first().packageName))
    }
}

class RootCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.ROOT
    override val harm = HarmCategory.DEVICE
    private val suPaths = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/system/bin/.ext/.su", "/system/usr/we-need-root/su-backup",
        "/system/app/Superuser.apk", "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su", "/su/bin/su",
        "/system/sd/xbin/su", "/system/bin/failsafe/su", "/vendor/bin/su", "/odm/bin/su", "/product/bin/su",
    )
    private val rootManagers = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu", "com.koushikdutta.superuser", "com.noshufou.android.su", "me.weishu.kernelsu")

    override suspend fun run(): CheckResult = withContext(Dispatchers.IO) {
        val ev = mutableListOf<Evidence>()
        for (p in suPaths) if (runCatching { File(p).exists() }.getOrDefault(false)) ev += Evidence("su binary", p, "filesystem")
        val tags = Build.TAGS ?: ""
        if (tags.contains("test-keys")) ev += Evidence("Build.TAGS", tags, "Build")
        for (pkg in rootManagers) if (runCatching { env.pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)) ev += Evidence("root manager app", pkg, "PackageManager")
        if (ev.isEmpty()) pass(id, harm, listOf(Evidence("Build.TAGS", tags, "Build"), Evidence("su_paths_checked", suPaths.size.toString())))
        else attention(id, harm, Severity.HIGH, ev, FixAction.Instructions("root"))
    }
}

class PlayProtectCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.PLAY_PROTECT
    override val harm = HarmCategory.MONEY
    override suspend fun run(): CheckResult {
        // No public API. Some builds expose the package verifier switch in Settings.Global; treat it as an indirect signal.
        val verifier = env.globalInt("package_verifier_enable")
        val consent = env.globalInt("package_verifier_user_consent")
        val fix = FixAction.OpenSettings("com.google.android.gms.settings.VERIFY_APPS_SETTINGS")
        if (verifier == null && consent == null) return unavailable(id, harm, "No readable Play Protect state on this device", fix)
        val ev = listOfNotNull(
            verifier?.let { Evidence("package_verifier_enable", it.toString(), "Settings.Global") },
            consent?.let { Evidence("package_verifier_user_consent", it.toString(), "Settings.Global") },
        )
        val off = (verifier == 0) || (consent != null && consent < 0)
        return if (off) attention(id, harm, Severity.HIGH, ev, fix, confidence = 0.6f) else pass(id, harm, ev, confidence = 0.6f)
    }
}

class LockScreenNotificationsCheck(private val env: CheckEnv) : DeviceCheck {
    override val id = CheckIds.LOCK_SCREEN_NOTIFICATIONS
    override val harm = HarmCategory.PRIVACY
    override suspend fun run(): CheckResult {
        val show = env.secureInt("lock_screen_show_notifications")
        val private = env.secureInt("lock_screen_allow_private_notifications")
        if (show == null) return unavailable(id, harm, "lock_screen_show_notifications unreadable", FixAction.OpenSettings("android.settings.NOTIFICATION_SETTINGS"))
        val ev = listOfNotNull(
            Evidence("lock_screen_show_notifications", show.toString(), "Settings.Secure"),
            private?.let { Evidence("lock_screen_allow_private_notifications", it.toString(), "Settings.Secure") },
        )
        val exposes = show == 1 && (private == null || private == 1)
        return if (exposes) attention(id, harm, Severity.LOW, ev, FixAction.OpenSettings("android.settings.NOTIFICATION_SETTINGS")) else pass(id, harm, ev)
    }
}

/** Registry of all device checks; `runOne` powers "Verify again". */
@Singleton
class DeviceCheckRegistry @Inject constructor(@ApplicationContext context: Context) {
    private val env = CheckEnv(context)
    val checks: List<DeviceCheck> = listOf(
        ScreenLockCheck(env), SecurityPatchCheck(), OsVersionCheck(), DeveloperOptionsCheck(env), UsbDebuggingCheck(env),
        UnknownSourcesCheck(env), StorageEncryptionCheck(env), AccessibilityServicesCheck(env), DeviceAdminsCheck(env),
        NotificationListenersCheck(env), OverlayAppsCheck(env), RootCheck(env), PlayProtectCheck(env), LockScreenNotificationsCheck(env),
    )

    suspend fun runAll(onEach: suspend (Int, Int, String) -> Unit = { _, _, _ -> }): List<CheckResult> {
        val out = ArrayList<CheckResult>(checks.size)
        checks.forEachIndexed { i, c ->
            out += safeRun(c)
            onEach(i + 1, checks.size, c.id)
        }
        return out
    }

    suspend fun runOne(id: String): CheckResult? = checks.firstOrNull { it.id == id }?.let { safeRun(it) }

    private suspend fun safeRun(c: DeviceCheck): CheckResult = try {
        withContext(Dispatchers.IO) { c.run() }
    } catch (e: Exception) {
        CheckResult(c.id, CheckStatus.ERROR, Severity.INFO, c.harm, listOf(Evidence("error", e.javaClass.simpleName)))
    }
}
