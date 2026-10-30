package com.biofield.securitymanager

import com.biofield.securitymanager.engine.rules.AppFacts
import com.biofield.securitymanager.engine.rules.BrandLookalikeDetector
import com.biofield.securitymanager.engine.rules.BrandMatch
import com.biofield.securitymanager.engine.rules.ScamRuleEngine
import com.biofield.securitymanager.engine.rules.TriageVerdict
import com.biofield.securitymanager.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamRuleEngineTest {
    private val engine = ScamRuleEngine(TestAssets.scamRules)

    private fun facts(
        sideloaded: Boolean = true,
        installSource: String = "MESSAGING",
        perms: Set<String> = emptySet(),
        notif: Boolean = false,
        a11y: Boolean = false,
        admin: Boolean = false,
        targetSdk: Int = 34,
        debuggable: Boolean = false,
        days: Int = 100,
        label: String = "Photo Editor",
        brand: BrandMatch? = null,
        generic: Boolean = false,
        system: Boolean = false,
    ) = AppFacts(
        packageName = "com.example.app", label = label, installSource = installSource, installerPackage = "com.whatsapp",
        isSystem = system, sideloaded = sideloaded, requestedPermissions = perms, grantedPermissions = perms,
        declaresNotificationListener = notif, declaresAccessibilityService = a11y, declaresDeviceAdmin = admin,
        hasLauncherIcon = true, targetSdk = targetSdk, debuggable = debuggable, installedDaysAgo = days,
        brandMatch = brand, genericLureLabel = generic,
    )

    private fun ids(f: AppFacts) = engine.evaluate(f, "en").map { it.ruleId }.toSet()

    @Test fun `clean store app fires nothing`() {
        val f = facts(sideloaded = false, installSource = "PLAY", perms = setOf("android.permission.RECEIVE_SMS"))
        assertTrue(ids(f).isEmpty())
        assertEquals(TriageVerdict.NONE, ScamRuleEngine.verdictFor(engine.evaluate(f, "en")))
    }

    @Test fun `sideloaded sms fires critical`() {
        val fired = engine.evaluate(facts(perms = setOf("android.permission.READ_SMS")), "en")
        assertTrue(fired.any { it.ruleId == "sideload_sms" && it.severity == Severity.CRITICAL })
        assertEquals(TriageVerdict.LIKELY_HARMFUL, ScamRuleEngine.verdictFor(fired))
        assertTrue(fired.first { it.ruleId == "sideload_sms" }.evidence.contains("READ_SMS"))
    }

    @Test fun `sideloaded without sms does not fire sms rule`() {
        assertFalse("sideload_sms" in ids(facts(perms = setOf("android.permission.CAMERA"))))
    }

    @Test fun `notification listener and accessibility rules`() {
        assertTrue("sideload_notification_listener" in ids(facts(notif = true)))
        assertFalse("sideload_notification_listener" in ids(facts(notif = false)))
        assertTrue("sideload_accessibility" in ids(facts(a11y = true)))
        assertFalse("sideload_accessibility" in ids(facts(a11y = true, sideloaded = false, installSource = "PLAY")))
    }

    @Test fun `overlay and device admin are high`() {
        val overlay = engine.evaluate(facts(perms = setOf("android.permission.SYSTEM_ALERT_WINDOW")), "en")
        assertEquals(Severity.HIGH, overlay.first { it.ruleId == "sideload_overlay" }.severity)
        assertEquals(TriageVerdict.SUSPICIOUS, ScamRuleEngine.verdictFor(overlay))
        assertTrue("sideload_device_admin" in ids(facts(admin = true)))
    }

    @Test fun `brand lookalike fires only when not store and not official`() {
        val match = BrandMatch("sbi", "State Bank of India", "yono", isOfficialPackage = false)
        assertTrue("brand_lookalike_not_store" in ids(facts(label = "YONO Lite", brand = match)))
        val official = BrandMatch("sbi", "State Bank of India", "yono", isOfficialPackage = true)
        assertFalse("brand_lookalike_not_store" in ids(facts(label = "YONO SBI", brand = official)))
        assertFalse("brand_lookalike_not_store" in ids(facts(label = "YONO Lite", brand = match, sideloaded = false, installSource = "PLAY")))
    }

    @Test fun `generic lure fires only without a specific brand`() {
        assertTrue("generic_lure_label_not_store" in ids(facts(label = "KYC Update", generic = true)))
        val match = BrandMatch("hdfc", "HDFC Bank", "hdfc", false)
        val both = ids(facts(label = "HDFC KYC", generic = true, brand = match))
        assertTrue("brand_lookalike_not_store" in both)
        assertFalse("generic_lure_label_not_store" in both)
    }

    @Test fun `target sdk and debuggable are low and ignore system apps`() {
        assertTrue("low_target_sdk" in ids(facts(targetSdk = 25, sideloaded = false, installSource = "PLAY")))
        assertFalse("low_target_sdk" in ids(facts(targetSdk = 26)))
        assertFalse("low_target_sdk" in ids(facts(targetSdk = 20, system = true)))
        assertTrue("debuggable" in ids(facts(debuggable = true)))
        assertEquals(TriageVerdict.REVIEW, ScamRuleEngine.verdictFor(engine.evaluate(facts(debuggable = true), "en")))
    }

    @Test fun `new sideload rule requires another rule`() {
        assertFalse("new_sideload_with_risk" in ids(facts(days = 2)))
        val fired = ids(facts(days = 2, perms = setOf("android.permission.SYSTEM_ALERT_WINDOW")))
        assertTrue("new_sideload_with_risk" in fired)
        assertFalse("new_sideload_with_risk" in ids(facts(days = 30, perms = setOf("android.permission.SYSTEM_ALERT_WINDOW"))))
    }

    @Test fun `hindi explanations exist for every rule`() {
        for (r in TestAssets.scamRules.rules) {
            assertTrue(r.id, r.explanation.hi.isNotBlank() && r.explanation.hi != r.explanation.en)
            assertTrue(r.id, r.evidence.en.isNotBlank())
        }
        val hi = engine.evaluate(facts(perms = setOf("android.permission.READ_SMS")), "hi")
        assertTrue(hi.first().explanation.contains("OTP"))
    }

    @Test fun `brand detector matches labels and official packages`() {
        val det = BrandLookalikeDetector(TestAssets.brands)
        val m = det.matchLabel("RTO e-Challan Pay", "com.fake.rto")
        assertEquals("parivahan", m?.brandId)
        assertFalse(m!!.isOfficialPackage)
        assertTrue(det.matchLabel("mParivahan", "com.nic.mparivahan")!!.isOfficialPackage)
        assertEquals(null, det.matchLabel("Calculator", "com.calc"))
        assertTrue(det.isGenericLure("Instant Loan Cashback"))
        assertFalse(det.isGenericLure("Notes"))
        // short keyword "vi" must not match inside words
        assertEquals(null, det.matchLabel("Video Player", "com.video"))
    }
}
