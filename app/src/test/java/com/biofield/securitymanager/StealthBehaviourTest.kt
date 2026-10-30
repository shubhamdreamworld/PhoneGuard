package com.biofield.securitymanager

import com.biofield.securitymanager.engine.rules.AppFacts
import com.biofield.securitymanager.engine.rules.ScamRuleEngine
import com.biofield.securitymanager.engine.rules.TriageVerdict
import com.biofield.securitymanager.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Covers the post-install stealth signals.
 *
 * Vijay, Saavedra and Hutchings (2025) found that hiding the launcher icon
 * after installation is the one technique shared by every stalkerware family
 * they analysed, from 2012 to 2024. A point-in-time scan cannot see it, so
 * these rules depend on comparing an app against an earlier observation.
 *
 * The negative cases matter as much as the positive ones: an app that simply
 * has no icon (a keyboard, a plugin, a device-admin tool) must not be branded
 * as surveillance on that basis alone.
 */
class StealthBehaviourTest {
    private val engine = ScamRuleEngine(TestAssets.scamRules)

    private fun facts(
        hasIcon: Boolean = true,
        iconHiddenAfterInstall: Boolean = false,
        perms: Set<String> = emptySet(),
        granted: Set<String> = perms,
        sideloaded: Boolean = true,
        system: Boolean = false,
        days: Int = 100,
    ) = AppFacts(
        packageName = "com.example.app", label = "Sync Service", installSource = "BROWSER",
        installerPackage = "com.android.chrome", isSystem = system, sideloaded = sideloaded,
        requestedPermissions = perms, grantedPermissions = granted,
        declaresNotificationListener = false, declaresAccessibilityService = false,
        declaresDeviceAdmin = false, hasLauncherIcon = hasIcon, targetSdk = 34,
        debuggable = false, installedDaysAgo = days, iconHiddenAfterInstall = iconHiddenAfterInstall,
    )

    private fun ids(f: AppFacts) = engine.evaluate(f, "en").map { it.ruleId }.toSet()

    @Test fun `app that hides its icon after install is critical`() {
        val fired = engine.evaluate(facts(hasIcon = false, iconHiddenAfterInstall = true), "en")
        assertTrue(fired.any { it.ruleId == "icon_hidden_after_install" && it.severity == Severity.CRITICAL })
        assertEquals(TriageVerdict.LIKELY_HARMFUL, ScamRuleEngine.verdictFor(fired))
    }

    @Test fun `hidden icon plus granted location is critical`() {
        val f = facts(hasIcon = false, perms = setOf("android.permission.ACCESS_FINE_LOCATION"))
        assertTrue(ids(f).contains("hidden_icon_with_location"))
    }

    /** The combination is what matters: location alone, with an icon, is ordinary. */
    @Test fun `location alone with a visible icon is not flagged as stealth`() {
        val f = facts(hasIcon = true, perms = setOf("android.permission.ACCESS_FINE_LOCATION"))
        assertFalse(ids(f).contains("hidden_icon_with_location"))
        assertFalse(ids(f).contains("icon_hidden_after_install"))
    }

    /** Requested but not granted is capability, not surveillance. */
    @Test fun `hidden icon with location requested but denied is not flagged`() {
        val f = facts(
            hasIcon = false,
            perms = setOf("android.permission.ACCESS_FINE_LOCATION"),
            granted = emptySet(),
        )
        assertFalse(ids(f).contains("hidden_icon_with_location"))
    }

    /** Plenty of legitimate apps ship without a launcher icon. */
    @Test fun `no icon on its own is not enough`() {
        val f = facts(hasIcon = false)
        assertFalse(ids(f).contains("icon_hidden_after_install"))
        assertFalse(ids(f).contains("hidden_icon_with_location"))
    }

    @Test fun `system apps are never flagged for stealth`() {
        val f = facts(hasIcon = false, iconHiddenAfterInstall = true, system = true, sideloaded = false)
        assertFalse(ids(f).contains("icon_hidden_after_install"))
        assertFalse(ids(f).contains("hidden_icon_with_location"))
    }

    /** A recent sideload only escalates once a real signal has already fired. */
    @Test fun `recent sideload escalates on a stealth signal`() {
        val stealthy = facts(hasIcon = false, iconHiddenAfterInstall = true, days = 1)
        assertTrue(ids(stealthy).contains("new_sideload_with_risk"))

        val ordinary = facts(days = 1)
        assertFalse(ids(ordinary).contains("new_sideload_with_risk"))
    }
}
