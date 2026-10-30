package com.biofield.securitymanager.engine.inventory

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.biofield.securitymanager.data.db.AppEntity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.coroutines.coroutineContext

/** Builds the app inventory from PackageManager. Runs on Dispatchers.IO, cancellable per package. */
@Singleton
class InventoryScanner @Inject constructor(@ApplicationContext private val context: Context) {

    private val pm: PackageManager get() = context.packageManager

    /**
     * Whether each installing package is itself a system app.
     *
     * A device has a handful of installers for hundreds of apps, so this is
     * resolved once per installer instead of once per app.
     */
    private val systemInstallerCache = mutableMapOf<String, Boolean>()

    suspend fun listPackageNames(): List<String> = withContext(Dispatchers.IO) {
        pm.getInstalledApplications(0).map { it.packageName }
    }

    /** Scans every installed package. `onProgress(done, total, label)` is invoked per package. */
    suspend fun scanAll(onProgress: suspend (Int, Int, String) -> Unit = { _, _, _ -> }): List<AppEntity> = withContext(Dispatchers.IO) {
        val apps = pm.getInstalledApplications(0)
        val now = System.currentTimeMillis()
        val launcherPkgs = launcherPackages()
        val out = ArrayList<AppEntity>(apps.size)
        apps.forEachIndexed { i, ai ->
            coroutineContext.ensureActive()
            scanOne(ai.packageName, now, launcherPkgs)?.let { out += it }
            onProgress(i + 1, apps.size, ai.loadLabelSafe())
        }
        out
    }

    suspend fun scanOne(packageName: String): AppEntity? = withContext(Dispatchers.IO) {
        scanOne(packageName, System.currentTimeMillis(), launcherPackages())
    }

    /**
     * Every APK file that makes up an installed package: the base APK plus split APKs (ABI, density, language and
     * dynamic-feature splits). Feature splits carry their own `classes*.dex`, so the tracker scan must read them too.
     * Empty when the package is gone; never throws.
     */
    suspend fun apkPaths(packageName: String): List<String> = withContext(Dispatchers.IO) {
        try {
            val ai = pm.getApplicationInfo(packageName, 0)
            (listOfNotNull(ai.sourceDir) + ai.splitSourceDirs.orEmpty().filterNotNull()).distinct()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun launcherPackages(): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return try {
            pm.queryIntentActivities(intent, 0).map { it.activityInfo.packageName }.toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun ApplicationInfo.loadLabelSafe(): String = try { loadLabel(pm).toString() } catch (_: Exception) { packageName }

    private fun scanOne(packageName: String, now: Long, launcherPkgs: Set<String>): AppEntity? {
        val info: PackageInfo = try {
            pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or signingFlag())
        } catch (_: Exception) {
            // Fall back without components if the package is too large for a single binder transaction.
            try { pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS or signingFlag()) } catch (_: Exception) { return null }
        }
        val ai = info.applicationInfo ?: return null
        val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val installer = InstallSourceResolver.installerOf(pm, packageName)
        // Cached per scan: a handful of installers account for every app, and
        // this would otherwise be one PackageManager lookup per installed app.
        val installerIsSystem = installer?.let {
            systemInstallerCache.getOrPut(it) { InstallSourceResolver.isSystemInstaller(pm, it) }
        } ?: false
        val source = InstallSourceResolver.categoryOf(installer, isSystem, installerIsSystem)
        val requested = info.requestedPermissions?.toList().orEmpty()
        val flags = info.requestedPermissionsFlags
        val granted = requested.filterIndexed { idx, _ ->
            flags != null && idx < flags.size && (flags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }
        val services = info.services.orEmpty()
        val receivers = info.receivers.orEmpty()
        val notifListener = services.any { it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" }
        val accessibility = services.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }
        val deviceAdmin = receivers.any { it.permission == "android.permission.BIND_DEVICE_ADMIN" }
        val apkFile = File(ai.sourceDir ?: "")
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
        return AppEntity(
            packageName = packageName,
            label = ai.loadLabelSafe(),
            versionName = info.versionName,
            versionCode = versionCode,
            installerPackage = installer,
            installSource = source,
            sideloaded = !isSystem && !InstallSourceResolver.isStore(source),
            firstInstallTime = info.firstInstallTime,
            lastUpdateTime = info.lastUpdateTime,
            targetSdk = ai.targetSdkVersion,
            debuggable = (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            certSha256 = CertificateExtractor.sha256List(info).joinToString(","),
            certSha1 = CertificateExtractor.sha1List(info).joinToString(","),
            isSystem = isSystem,
            hasLauncherIcon = packageName in launcherPkgs,
            sourceDir = ai.sourceDir ?: "",
            apkSizeBytes = runCatching { apkFile.length() }.getOrDefault(0L),
            declaresNotificationListener = notifListener,
            declaresAccessibilityService = accessibility,
            declaresDeviceAdmin = deviceAdmin,
            requestsOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested,
            requestsInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in requested,
            requestedPermissions = requested.joinToString(","),
            grantedPermissions = granted.joinToString(","),
            lastSeenAt = now,
        )
    }

    private fun signingFlag(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
}
