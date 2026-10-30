package com.biofield.securitymanager.engine.rules

/**
 * Static facts about one installed app, derived from PackageManager only. Pure data so the rule engine
 * is unit-testable without Android.
 */
data class AppFacts(
    val packageName: String,
    val label: String,
    /** Human-readable installer category: PLAY, OEM_STORE, BROWSER, MESSAGING, FILE_MANAGER, ADB, SYSTEM, UNKNOWN */
    val installSource: String,
    val installerPackage: String?,
    val isSystem: Boolean,
    val sideloaded: Boolean,
    val requestedPermissions: Set<String>,
    val grantedPermissions: Set<String>,
    val declaresNotificationListener: Boolean,
    val declaresAccessibilityService: Boolean,
    val declaresDeviceAdmin: Boolean,
    val hasLauncherIcon: Boolean,
    val targetSdk: Int,
    val debuggable: Boolean,
    val installedDaysAgo: Int,
    /**
     * This app showed a launcher icon once and no longer does.
     *
     * Behavioural rather than static: it can only be known by comparing two
     * observations, which is why it is carried through from the inventory
     * cache rather than read from PackageManager.
     */
    val iconHiddenAfterInstall: Boolean = false,
    /** Set by BrandLookalikeDetector. */
    val brandMatch: BrandMatch? = null,
    val genericLureLabel: Boolean = false,
    /** Lowercase hex SHA-1 fingerprints of the signing certificates; matched against the stalkerware list. */
    val certSha1: Set<String> = emptySet(),
) {
    val fromStore: Boolean get() = installSource == "PLAY" || installSource == "OEM_STORE" || installSource == "SYSTEM" || isSystem
}

data class BrandMatch(val brandId: String, val brandName: String, val keyword: String, val isOfficialPackage: Boolean)
