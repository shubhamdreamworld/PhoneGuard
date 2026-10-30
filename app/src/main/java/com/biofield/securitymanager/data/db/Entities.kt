package com.biofield.securitymanager.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/** Cached inventory row for one installed package. Diffed on every refresh. */
@Entity(tableName = "apps", indices = [Index("sideloaded"), Index("isSystem")])
data class AppEntity(
    @PrimaryKey val packageName: String,
    val label: String,
    val versionName: String?,
    val versionCode: Long,
    val installerPackage: String?,
    /** PLAY, OEM_STORE, BROWSER, MESSAGING, FILE_MANAGER, ADB, SYSTEM, UNKNOWN */
    val installSource: String,
    val sideloaded: Boolean,
    val firstInstallTime: Long,
    val lastUpdateTime: Long,
    val targetSdk: Int,
    val debuggable: Boolean,
    /** Comma-joined lowercase hex SHA-256 of signing certificates. */
    val certSha256: String,
    val isSystem: Boolean,
    val hasLauncherIcon: Boolean,
    val sourceDir: String,
    val apkSizeBytes: Long,
    /** Declares a NotificationListenerService. */
    val declaresNotificationListener: Boolean,
    val declaresAccessibilityService: Boolean,
    val declaresDeviceAdmin: Boolean,
    val requestsOverlay: Boolean,
    val requestsInstallPackages: Boolean,
    /** Comma-joined requested permissions (all). */
    val requestedPermissions: String,
    /** Comma-joined granted permissions. */
    val grantedPermissions: String,
    /** Triage verdict: NONE, REVIEW, SUSPICIOUS, LIKELY_HARMFUL. */
    val triageVerdict: String = "NONE",
    /** Comma-joined fired rule ids. */
    val triageRuleIds: String = "",
    /** Epoch millis of last tracker scan, 0 if never. */
    val trackerScanAt: Long = 0,
    val trackerCount: Int = 0,
    /**
     * Set when this app was once seen with a launcher icon and later without one.
     *
     * Hiding the launcher icon after installation — via
     * `PackageManager.setComponentEnabledSetting(..., COMPONENT_ENABLED_STATE_DISABLED)`
     * — is the single most consistent stealth technique in the stalkerware
     * families studied by Vijay, Saavedra and Hutchings (2025), present from
     * Cerberus v2.2 (2012) through to 2024 releases and in every TheTruthSpy
     * version they analysed.
     *
     * A point-in-time scan cannot see it: the app ships with an icon, passes
     * inspection, then hides once installed. Only a comparison against an
     * earlier observation reveals it, which is why it is persisted here rather
     * than derived.
     */
    val iconHiddenAfterInstall: Boolean = false,
    /** Epoch millis when the icon was observed to disappear, 0 if never. */
    val iconHiddenAt: Long = 0,
    /** Comma-joined lowercase hex SHA-1 of signing certificates (public stalkerware indicator lists publish SHA-1). */
    val certSha1: String = "",
    val lastSeenAt: Long,
) {
    val requestedSet: Set<String> get() = requestedPermissions.split(',').filter { it.isNotBlank() }.toSet()
    val grantedSet: Set<String> get() = grantedPermissions.split(',').filter { it.isNotBlank() }.toSet()
    val certSha1Set: Set<String> get() = certSha1.split(',').filter { it.isNotBlank() }.toSet()
}

@Entity(tableName = "app_trackers", primaryKeys = ["packageName", "trackerId"])
data class AppTrackerEntity(
    val packageName: String,
    val trackerId: String,
    val trackerName: String,
    val category: String,
    val matchedPrefix: String,
    val scannedAt: Long,
)

/** Last known permission state per app+permission, used for diffing. */
@Entity(tableName = "permission_state", primaryKeys = ["packageName", "permission"])
data class PermissionStateEntity(
    val packageName: String,
    val permission: String,
    val granted: Boolean,
    val snapshotAt: Long,
)

@Entity(tableName = "permission_events", indices = [Index("packageName"), Index("at")])
data class PermissionEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val permission: String,
    /** GRANTED, REVOKED, ADDED, REMOVED */
    val event: String,
    val at: Long,
)

@Entity(tableName = "scan_runs", indices = [Index("startedAt")])
data class ScanRunEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val startedAt: Long,
    val finishedAt: Long? = null,
    /** MANUAL, SCHEDULED, ON_INSTALL */
    val trigger: String,
    /** RUNNING, DONE, CANCELLED, FAILED */
    val status: String,
    val appsScanned: Int = 0,
    val dbVersion: String,
    val passCount: Int = 0,
    val attentionCount: Int = 0,
    val unavailableCount: Int = 0,
    val criticalCount: Int = 0,
    val newFindings: Int = 0,
    val resolvedFindings: Int = 0,
)

@Entity(tableName = "findings", indices = [Index("runId"), Index("current"), Index("checkId", "packageName")])
data class FindingEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val runId: Long,
    val checkId: String,
    val packageName: String?,
    val subject: String?,
    val status: String,
    val severity: String,
    val harm: String,
    val confidence: Float?,
    val evidenceJson: String,
    val fixActionJson: String?,
    val explanationKey: String,
    val detail: String?,
    val timestamp: Long,
    /** True for rows belonging to the most recent completed run (the "current" findings). */
    val current: Boolean,
    val firstSeenAt: Long,
)

@Entity(tableName = "change_events", indices = [Index("at"), Index("kind")])
data class ChangeEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    /** APP_INSTALLED, APP_REMOVED, APP_UPDATED, PERMISSION_GRANTED, PERMISSION_REVOKED, FINDING_NEW, FINDING_RESOLVED, SCAN_COMPLETED, DB_VERSION */
    val kind: String,
    val packageName: String?,
    val title: String,
    val detail: String?,
    val at: Long,
)

@Entity(tableName = "smishing_checks", indices = [Index("at")])
data class SmishingCheckEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    /** SHA-256 of the normalised text; raw text is never stored. */
    val textHash: String,
    /** First 120 chars of the text, used only as a local preview. */
    val preview: String,
    /** LIKELY_SCAM, SUSPICIOUS, NO_RED_FLAGS */
    val verdict: String,
    val score: Int,
    val reasonsJson: String,
    val urlsJson: String,
    /** SHARE, PASTE, LISTENER */
    val source: String,
    val at: Long,
)
