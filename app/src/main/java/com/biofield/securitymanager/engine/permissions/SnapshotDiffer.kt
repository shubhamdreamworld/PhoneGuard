package com.biofield.securitymanager.engine.permissions

/** One (package, permission) -> granted state. */
data class PermissionSnapshot(val states: Map<Pair<String, String>, Boolean>)

enum class PermissionChangeKind { GRANTED, REVOKED, ADDED, REMOVED }

data class PermissionChange(val packageName: String, val permission: String, val kind: PermissionChangeKind)

/**
 * Pure diff between two permission snapshots.
 * - GRANTED: existed before as not granted (or newly appeared granted) -> now granted
 * - REVOKED: granted before -> now not granted
 * - ADDED: permission newly requested (not granted) by an existing or new package
 * - REMOVED: permission no longer requested (package updated or uninstalled)
 */
object SnapshotDiffer {
    fun diff(old: PermissionSnapshot, new: PermissionSnapshot, trackRemovedPackages: Boolean = true): List<PermissionChange> {
        val out = mutableListOf<PermissionChange>()
        for ((key, granted) in new.states) {
            val before = old.states[key]
            when {
                before == null && granted -> out += PermissionChange(key.first, key.second, PermissionChangeKind.GRANTED)
                before == null && !granted -> out += PermissionChange(key.first, key.second, PermissionChangeKind.ADDED)
                before == false && granted -> out += PermissionChange(key.first, key.second, PermissionChangeKind.GRANTED)
                before == true && !granted -> out += PermissionChange(key.first, key.second, PermissionChangeKind.REVOKED)
            }
        }
        if (trackRemovedPackages) {
            for ((key, _) in old.states) if (key !in new.states) out += PermissionChange(key.first, key.second, PermissionChangeKind.REMOVED)
        }
        return out.sortedWith(compareBy({ it.packageName }, { it.permission }))
    }
}
