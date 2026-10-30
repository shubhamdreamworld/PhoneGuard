package com.biofield.securitymanager.data.repo

import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppDao
import com.biofield.securitymanager.data.db.AppEntity
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.db.PermissionDao
import com.biofield.securitymanager.data.db.PermissionEventEntity
import com.biofield.securitymanager.data.db.PermissionStateEntity
import com.biofield.securitymanager.engine.inventory.InventoryScanner
import com.biofield.securitymanager.engine.permissions.PermissionChange
import com.biofield.securitymanager.engine.permissions.PermissionChangeKind
import com.biofield.securitymanager.engine.permissions.PermissionGroups
import com.biofield.securitymanager.engine.permissions.PermissionSnapshot
import com.biofield.securitymanager.engine.permissions.SnapshotDiffer
import com.biofield.securitymanager.engine.rules.AppFacts
import com.biofield.securitymanager.engine.rules.BrandLookalikeDetector
import kotlinx.coroutines.flow.Flow
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

object ChangeKinds {
    const val APP_INSTALLED = "APP_INSTALLED"
    const val APP_REMOVED = "APP_REMOVED"
    const val APP_UPDATED = "APP_UPDATED"
    const val PERMISSION_GRANTED = "PERMISSION_GRANTED"
    const val PERMISSION_REVOKED = "PERMISSION_REVOKED"
    /** An app that previously showed a launcher icon no longer does. */
    const val APP_HID_ICON = "APP_HID_ICON"
    const val FINDING_NEW = "FINDING_NEW"
    const val FINDING_RESOLVED = "FINDING_RESOLVED"
    const val SCAN_COMPLETED = "SCAN_COMPLETED"
    const val DB_VERSION = "DB_VERSION"
}

data class InventoryDiff(val installed: List<AppEntity>, val removed: List<AppEntity>, val updated: List<AppEntity>, val permissionChanges: List<PermissionChange>)

/** Owns the cached app inventory in Room, diffs it on refresh and records change + permission events. */
@Singleton
class AppInventoryRepository @Inject constructor(
    private val scanner: InventoryScanner,
    private val appDao: AppDao,
    private val permissionDao: PermissionDao,
    private val changeEventDao: ChangeEventDao,
    private val loader: BundledDatabaseLoader,
) {
    fun observeApps(): Flow<List<AppEntity>> = appDao.observeAll()
    fun observeApp(pkg: String): Flow<AppEntity?> = appDao.observe(pkg)
    suspend fun getApps(): List<AppEntity> = appDao.getAll()
    suspend fun getApp(pkg: String): AppEntity? = appDao.get(pkg)

    /** Base + split APK paths for the tracker scan; falls back to the cached `sourceDir` when PackageManager has no answer. */
    suspend fun apkPaths(app: AppEntity): List<String> = scanner.apkPaths(app.packageName).ifEmpty { listOf(app.sourceDir) }

    /** Full refresh: rescans every package, diffs against Room, writes events. */
    suspend fun refreshAll(onProgress: suspend (Int, Int, String) -> Unit = { _, _, _ -> }): InventoryDiff {
        val fresh = scanner.scanAll(onProgress)
        return applyDiff(fresh, fullSnapshot = true)
    }

    /** Refresh one package after a PACKAGE_* broadcast. Returns the entity if the package still exists. */
    suspend fun refreshOne(pkg: String): AppEntity? {
        val fresh = scanner.scanOne(pkg)
        val existing = appDao.get(pkg)
        if (fresh == null) {
            if (existing != null) applyRemoval(listOf(existing))
            return null
        }
        applyDiff(listOf(fresh), fullSnapshot = false)
        return fresh
    }

    private suspend fun applyDiff(fresh: List<AppEntity>, fullSnapshot: Boolean): InventoryDiff {
        val now = System.currentTimeMillis()
        val existing = appDao.getAll().associateBy { it.packageName }
        val freshMap = fresh.associateBy { it.packageName }
        val installed = fresh.filter { it.packageName !in existing }
        val updated = fresh.filter { f -> existing[f.packageName]?.let { it.versionCode != f.versionCode || it.lastUpdateTime != f.lastUpdateTime } == true }
        val removed = if (fullSnapshot) existing.values.filter { it.packageName !in freshMap } else emptyList()

        /*
         * Apps that have hidden their launcher icon since we last looked.
         *
         * This is the behaviour a point-in-time scan cannot catch: the app
         * installs with a visible icon and disables its launcher component
         * afterwards. Vijay et al. (2025) found this in every stalkerware
         * family they analysed, spanning 2012 to 2024, which makes it the
         * highest-value signal available to an on-device scanner.
         *
         * The flag is sticky. An app that hides its icon and later restores it
         * has still demonstrated the behaviour, and un-hiding is itself a
         * common response to being discovered.
         */
        val hidIcon = fresh.filter { f ->
            val old = existing[f.packageName]
            old != null && old.hasLauncherIcon && !f.hasLauncherIcon && !f.isSystem
        }
        val hidIconPackages = hidIcon.map { it.packageName }.toSet()

        // Preserve triage/tracker cache for unchanged apps.
        val merged = fresh.map { f ->
            val old = existing[f.packageName]
            val stealth = f.copy(
                iconHiddenAfterInstall = old?.iconHiddenAfterInstall == true || f.packageName in hidIconPackages,
                iconHiddenAt = when {
                    f.packageName in hidIconPackages && old?.iconHiddenAt == 0L -> now
                    else -> old?.iconHiddenAt ?: 0L
                },
            )
            if (old != null && old.versionCode == f.versionCode && old.lastUpdateTime == f.lastUpdateTime) {
                stealth.copy(triageVerdict = old.triageVerdict, triageRuleIds = old.triageRuleIds, trackerScanAt = old.trackerScanAt, trackerCount = old.trackerCount)
            } else stealth
        }
        appDao.upsertAll(merged)
        if (removed.isNotEmpty()) applyRemoval(removed)

        val events = mutableListOf<ChangeEventEntity>()
        installed.forEach { events += ChangeEventEntity(kind = ChangeKinds.APP_INSTALLED, packageName = it.packageName, title = it.label, detail = it.installSource, at = now) }
        updated.forEach { events += ChangeEventEntity(kind = ChangeKinds.APP_UPDATED, packageName = it.packageName, title = it.label, detail = it.versionName, at = now) }
        hidIcon.forEach { events += ChangeEventEntity(kind = ChangeKinds.APP_HID_ICON, packageName = it.packageName, title = it.label, detail = it.installSource, at = now) }
        if (events.isNotEmpty()) changeEventDao.insertAll(events)

        val permChanges = snapshotPermissions(merged, fullSnapshot, now)
        return InventoryDiff(installed, removed, updated, permChanges)
    }

    private suspend fun applyRemoval(removed: List<AppEntity>) {
        val now = System.currentTimeMillis()
        appDao.deleteAll(removed.map { it.packageName })
        removed.forEach { permissionDao.deleteStateForApp(it.packageName) }
        changeEventDao.insertAll(removed.map { ChangeEventEntity(kind = ChangeKinds.APP_REMOVED, packageName = it.packageName, title = it.label, detail = null, at = now) })
    }

    /** Diffs dangerous-permission state against the stored snapshot and records permission events. */
    private suspend fun snapshotPermissions(apps: List<AppEntity>, full: Boolean, now: Long): List<PermissionChange> {
        val groups = PermissionGroups(loader.get().permissionExplanations)
        val pkgs = apps.map { it.packageName }.toSet()
        val oldRows = permissionDao.getAllState().filter { full || it.packageName in pkgs }
        val old = PermissionSnapshot(oldRows.associate { (it.packageName to it.permission) to it.granted })
        val newStates = HashMap<Pair<String, String>, Boolean>()
        for (a in apps) {
            val granted = a.grantedSet
            for (p in a.requestedSet) if (groups.isDangerous(p) || p == PermissionGroups.OVERLAY || p == PermissionGroups.INSTALL_PACKAGES) {
                newStates[a.packageName to p] = p in granted
            }
        }
        val changes = SnapshotDiffer.diff(old, PermissionSnapshot(newStates), trackRemovedPackages = full)
        if (oldRows.isEmpty() && full) {
            // First snapshot: store state silently, do not flood the timeline with "granted" events.
            permissionDao.upsertState(newStates.map { (k, v) -> PermissionStateEntity(k.first, k.second, v, now) })
            return emptyList()
        }
        permissionDao.upsertState(newStates.map { (k, v) -> PermissionStateEntity(k.first, k.second, v, now) })
        val removedKeys = changes.filter { it.kind == PermissionChangeKind.REMOVED }
        removedKeys.groupBy { it.packageName }.forEach { (pkg, l) -> permissionDao.deleteState(pkg, l.map { it.permission }) }
        if (changes.isNotEmpty()) {
            permissionDao.insertEvents(changes.map { PermissionEventEntity(packageName = it.packageName, permission = it.permission, event = it.kind.name, at = now) })
            val labels = apps.associate { it.packageName to it.label }
            val visible = changes.filter { it.kind == PermissionChangeKind.GRANTED || it.kind == PermissionChangeKind.REVOKED }
            if (visible.isNotEmpty()) changeEventDao.insertAll(visible.map {
                ChangeEventEntity(
                    kind = if (it.kind == PermissionChangeKind.GRANTED) ChangeKinds.PERMISSION_GRANTED else ChangeKinds.PERMISSION_REVOKED,
                    packageName = it.packageName,
                    title = labels[it.packageName] ?: it.packageName,
                    detail = it.permission,
                    at = now,
                )
            })
        }
        return changes
    }

    /** Converts a cached entity into rule-engine facts, including brand matching. */
    suspend fun factsOf(app: AppEntity, now: Long = System.currentTimeMillis()): AppFacts {
        val brands = BrandLookalikeDetector(loader.get().brands)
        val days = TimeUnit.MILLISECONDS.toDays((now - app.firstInstallTime).coerceAtLeast(0)).toInt()
        return AppFacts(
            packageName = app.packageName,
            label = app.label,
            installSource = app.installSource,
            installerPackage = app.installerPackage,
            isSystem = app.isSystem,
            sideloaded = app.sideloaded,
            requestedPermissions = app.requestedSet,
            grantedPermissions = app.grantedSet,
            declaresNotificationListener = app.declaresNotificationListener,
            declaresAccessibilityService = app.declaresAccessibilityService,
            declaresDeviceAdmin = app.declaresDeviceAdmin,
            hasLauncherIcon = app.hasLauncherIcon,
            targetSdk = app.targetSdk,
            debuggable = app.debuggable,
            installedDaysAgo = days,
            iconHiddenAfterInstall = app.iconHiddenAfterInstall,
            brandMatch = brands.matchLabel(app.label, app.packageName),
            genericLureLabel = brands.isGenericLure(app.label),
            certSha1 = app.certSha1Set,
        )
    }

    suspend fun updateTriage(pkg: String, verdict: String, ruleIds: List<String>) = appDao.updateTriage(pkg, verdict, ruleIds.joinToString(","))
    suspend fun updateTrackerScan(pkg: String, count: Int) = appDao.updateTrackerScan(pkg, System.currentTimeMillis(), count)
}
