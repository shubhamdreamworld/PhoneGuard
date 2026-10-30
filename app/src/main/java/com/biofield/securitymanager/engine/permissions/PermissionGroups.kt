package com.biofield.securitymanager.engine.permissions

import com.biofield.securitymanager.data.assets.PermissionExplanationsDb

/** Maps raw permission strings to the plain-language groups in permission_explanations.json. */
class PermissionGroups(private val db: PermissionExplanationsDb) {
    private val byPermission: Map<String, String> = buildMap {
        for (g in db.groups) for (p in g.permissions) put(p, g.id)
    }

    val groupIds: List<String> get() = db.groups.map { it.id }

    fun groupOf(permission: String): String? = byPermission[permission]

    fun isDangerous(permission: String): Boolean = permission in byPermission

    fun group(id: String) = db.groups.firstOrNull { it.id == id }

    fun dangerousOf(perms: Collection<String>): Map<String, List<String>> =
        perms.mapNotNull { p -> byPermission[p]?.let { it to p } }.groupBy({ it.first }, { it.second })

    companion object {
        /** Special-access signals that are not runtime permissions. */
        const val SMS_READ = "android.permission.READ_SMS"
        const val SMS_RECEIVE = "android.permission.RECEIVE_SMS"
        const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
        const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
        const val PACKAGE_USAGE_STATS = "android.permission.PACKAGE_USAGE_STATS"
    }
}
