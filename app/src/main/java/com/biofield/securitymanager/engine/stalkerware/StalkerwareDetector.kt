package com.biofield.securitymanager.engine.stalkerware

import com.biofield.securitymanager.data.assets.StalkerwareDb
import com.biofield.securitymanager.engine.rules.AppFacts

data class StalkerwareAssessment(
    val knownFamily: String?,
    val knownSource: String?,
    val score: Int,
    val minScore: Int,
    val matchedSignals: List<String>,
) {
    val flagged: Boolean get() = knownFamily != null || score >= minScore
}

/** Known-list lookup plus a transparent weighted heuristic. System apps are never scored. */
class StalkerwareDetector(private val db: StalkerwareDb) {

    val isSeed: Boolean get() = db.seed || db.packages.isEmpty()

    fun assess(f: AppFacts): StalkerwareAssessment {
        val known = db.packages.firstOrNull { it.packageName == f.packageName }
        if (f.isSystem) return StalkerwareAssessment(known?.family, known?.source, 0, db.heuristic.minScore, emptyList())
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
        return StalkerwareAssessment(known?.family, known?.source, score, db.heuristic.minScore, signals)
    }
}
