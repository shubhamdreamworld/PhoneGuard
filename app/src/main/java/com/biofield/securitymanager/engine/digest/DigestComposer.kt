package com.biofield.securitymanager.engine.digest

import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.repo.ChangeKinds

/** What the weekly digest will say. Pure data so the composition rules are unit-tested. */
data class DigestSummary(
    val newFindings: Int,
    val criticalFindings: Int,
    val permissionGrants: Int,
    val appsInstalled: Int,
    val iconsHidden: Int,
    /** Up to three app labels worth reviewing: first those that hid an icon, then most permission grants, then new findings. */
    val reviewApps: List<String>,
) {
    val isEmpty: Boolean get() = newFindings == 0 && permissionGrants == 0 && appsInstalled == 0 && iconsHidden == 0
}

/**
 * Roadmap R1: one calm digest, at most weekly, that summarises what changed instead of interrupting at install time.
 * Resolved findings, scans and database-version events are deliberately left out; they are not actions for the user.
 */
object DigestComposer {
    const val REVIEW_LIMIT = 3

    fun compose(events: List<ChangeEventEntity>, since: Long): DigestSummary {
        val window = events.filter { it.at >= since }
        val findings = window.filter { it.kind == ChangeKinds.FINDING_NEW }
        val grants = window.filter { it.kind == ChangeKinds.PERMISSION_GRANTED }
        val installs = window.filter { it.kind == ChangeKinds.APP_INSTALLED }
        val hidden = window.filter { it.kind == ChangeKinds.APP_HID_ICON }

        val review = LinkedHashSet<String>()
        hidden.mapNotNull { it.title.takeIf(String::isNotBlank) }.forEach(review::add)
        grants.groupBy { it.title }.entries.sortedByDescending { it.value.size }.map { it.key }.filter { it.isNotBlank() }.forEach(review::add)
        findings.sortedByDescending { it.detail?.endsWith("CRITICAL") == true }.mapNotNull { it.title.takeIf(String::isNotBlank) }.forEach(review::add)

        return DigestSummary(
            newFindings = findings.size,
            criticalFindings = findings.count { it.detail?.endsWith("CRITICAL") == true },
            permissionGrants = grants.size,
            appsInstalled = installs.size,
            iconsHidden = hidden.size,
            reviewApps = review.take(REVIEW_LIMIT),
        )
    }
}
