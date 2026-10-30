package com.biofield.securitymanager.engine.stalkerware

import com.biofield.securitymanager.data.assets.StalkerwareDb
import com.biofield.securitymanager.engine.rules.AppFacts

data class StalkerwareAssessment(
    val knownFamily: String?,
    /** Citable URL of the indicator source for a known match, or null. */
    val knownSource: String?,
    /** "package" or "certificate" for a known match, or null. */
    val knownMatchKind: String?,
    /** "stalkerware" or "watchware" for a known match, or null. */
    val knownType: String?,
    val score: Int,
    val minScore: Int,
    val matchedSignals: List<String>,
) {
    val flagged: Boolean get() = knownFamily != null || score >= minScore
}

/**
 * Known-list lookup (package name, then signing-certificate SHA-1) plus a transparent weighted heuristic.
 * System apps are never scored or matched: a package on the system partition cannot have been sideloaded by
 * an abuser without root, and several stalkerware families deliberately reuse system-looking package names.
 */
class StalkerwareDetector(private val db: StalkerwareDb) {

    private val byPackage = db.packages.associateBy { it.packageName }
    private val byCert = db.certs.associateBy { normalise(it.certSha1) }

    val isSeed: Boolean get() = db.seed && db.packages.isEmpty()

    fun assess(f: AppFacts): StalkerwareAssessment {
        val none = StalkerwareAssessment(null, null, null, null, 0, db.heuristic.minScore, emptyList())
        if (f.isSystem) return none
        val pkg = byPackage[f.packageName]
        val cert = if (pkg == null) f.certSha1.asSequence().map(::normalise).mapNotNull { byCert[it] }.firstOrNull() else null
        val knownFamily = pkg?.family ?: cert?.family
        val knownSource = (pkg?.source ?: cert?.source)?.let(db::sourceUrl)
        val knownKind = when { pkg != null -> "package"; cert != null -> "certificate"; else -> null }
        val knownType = pkg?.type ?: cert?.type

        val w = db.heuristic.weights
        val signals = mutableListOf<String>()
        var score = 0
        fun add(key: String, cond: Boolean) { if (cond) { score += w[key] ?: 0; signals += key } }
        add("hiddenLauncherIcon", !f.hasLauncherIcon)
        add("deviceAdmin", f.declaresDeviceAdmin)
        add("accessibilityService", f.declaresAccessibilityService)
        add("notificationListener", f.declaresNotificationListener)
        add("locationPermission", f.requestedPermissions.any { it.endsWith("ACCESS_FINE_LOCATION") || it.endsWith("ACCESS_BACKGROUND_LOCATION") })
        add("smsPermission", f.requestedPermissions.any { it.endsWith("READ_SMS") || it.endsWith("RECEIVE_SMS") })
        add("callLogPermission", f.requestedPermissions.any { it.endsWith("READ_CALL_LOG") })
        add("recordAudioPermission", f.requestedPermissions.any { it.endsWith("RECORD_AUDIO") })
        add("notFromStore", !f.fromStore)
        return StalkerwareAssessment(knownFamily, knownSource, knownKind, knownType, score, db.heuristic.minScore, signals)
    }

    private fun normalise(hex: String) = hex.lowercase().replace(":", "").trim()
}
