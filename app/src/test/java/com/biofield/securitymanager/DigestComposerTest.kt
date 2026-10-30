package com.biofield.securitymanager

import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.repo.ChangeKinds
import com.biofield.securitymanager.engine.digest.DigestComposer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DigestComposerTest {
    private fun ev(kind: String, title: String, at: Long, detail: String? = null) = ChangeEventEntity(kind = kind, packageName = null, title = title, detail = detail, at = at)

    @Test fun `counts only user-actionable kinds inside the window`() {
        val since = 1_000L
        val events = listOf(
            ev(ChangeKinds.FINDING_NEW, "Spy", 999, "app_stalkerware|HIGH"), // before window
            ev(ChangeKinds.FINDING_NEW, "Spy", 1_000, "app_stalkerware|CRITICAL"),
            ev(ChangeKinds.FINDING_RESOLVED, "Spy", 1_001),
            ev(ChangeKinds.PERMISSION_GRANTED, "Torch", 1_002, "android.permission.CAMERA"),
            ev(ChangeKinds.PERMISSION_GRANTED, "Torch", 1_003, "android.permission.READ_SMS"),
            ev(ChangeKinds.PERMISSION_REVOKED, "Torch", 1_004),
            ev(ChangeKinds.APP_INSTALLED, "Game", 1_005),
            ev(ChangeKinds.APP_HID_ICON, "Hidden", 1_006),
            ev(ChangeKinds.SCAN_COMPLETED, "120", 1_007),
            ev(ChangeKinds.DB_VERSION, "2026.10.2", 1_008),
        )
        val d = DigestComposer.compose(events, since)
        assertEquals(1, d.newFindings)
        assertEquals(1, d.criticalFindings)
        assertEquals(2, d.permissionGrants)
        assertEquals(1, d.appsInstalled)
        assertEquals(1, d.iconsHidden)
        // Review order: icon hiders first, then most grants, then findings; capped at three, de-duplicated.
        assertEquals(listOf("Hidden", "Torch", "Spy"), d.reviewApps)
    }

    @Test fun `empty week produces an empty digest so no notification is posted`() {
        val d = DigestComposer.compose(listOf(ev(ChangeKinds.SCAN_COMPLETED, "10", 5), ev(ChangeKinds.FINDING_RESOLVED, "x", 6)), 0)
        assertTrue(d.isEmpty)
        assertTrue(d.reviewApps.isEmpty())
    }

    @Test fun `review list is capped at three`() {
        val events = (1..6).map { ev(ChangeKinds.PERMISSION_GRANTED, "App$it", it.toLong()) }
        assertEquals(DigestComposer.REVIEW_LIMIT, DigestComposer.compose(events, 0).reviewApps.size)
    }
}
