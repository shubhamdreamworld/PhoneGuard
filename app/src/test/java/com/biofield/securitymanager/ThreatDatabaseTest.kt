package com.biofield.securitymanager

import com.biofield.securitymanager.engine.rules.AppFacts
import com.biofield.securitymanager.engine.stalkerware.StalkerwareDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The bundled stalkerware list (Echap indicators, CC-BY 4.0) parses, is populated and matches known families. */
class ThreatDatabaseTest {
    private val db = TestAssets.stalkerware
    private val det = StalkerwareDetector(db)

    private fun facts(pkg: String, certs: Set<String> = emptySet(), system: Boolean = false) = AppFacts(
        packageName = pkg, label = "x", installSource = "FILE_MANAGER", installerPackage = null, isSystem = system, sideloaded = !system,
        requestedPermissions = emptySet(), grantedPermissions = emptySet(), declaresNotificationListener = false, declaresAccessibilityService = false,
        declaresDeviceAdmin = false, hasLauncherIcon = true, targetSdk = 34, debuggable = false, installedDaysAgo = 10, certSha1 = certs,
    )

    @Test fun `database parses and is populated`() {
        assertFalse(db.seed)
        assertTrue("expected > 100 packages, got ${db.packages.size}", db.packages.size > 100)
        assertTrue("expected > 100 certificates, got ${db.certs.size}", db.certs.size > 100)
        assertFalse(det.isSeed)
        assertEquals(db.packages.size, db.packages.map { it.packageName }.toSet().size) // no duplicates
        assertTrue(db.packages.all { it.packageName.matches(Regex("^[A-Za-z_][\\w]*(\\.[A-Za-z_][\\w]*)+$")) })
        assertTrue(db.certs.all { it.certSha1.matches(Regex("^[0-9a-f]{40}$")) })
    }

    @Test fun `every entry has provenance that resolves to a public URL`() {
        assertTrue(db.sources.isNotEmpty())
        val src = db.sources.getValue("echap")
        assertTrue(src.url.startsWith("https://github.com/AssoEchap/stalkerware-indicators"))
        assertTrue(src.license.contains("CC-BY"))
        assertTrue(db.packages.all { it.source in db.sources })
        assertTrue(db.certs.all { it.source in db.sources })
        assertEquals(src.url, db.sourceUrl("echap"))
        // Network indicators must never be present: local-only app.
        assertTrue(db.packages.none { it.packageName.contains("http") || it.packageName.endsWith(".com") && it.packageName.count { c -> c == '.' } == 1 && it.family.isBlank() })
    }

    @Test fun `known stalkerware package ids match`() {
        val cerberus = det.assess(facts("com.lsdroid.cerberus"))
        assertTrue(cerberus.flagged)
        assertEquals("Cerberus", cerberus.knownFamily)
        assertEquals("package", cerberus.knownMatchKind)
        assertEquals("stalkerware", cerberus.knownType)
        assertEquals(db.sources.getValue("echap").url, cerberus.knownSource)
        assertEquals("TheTruthSpy", det.assess(facts("com.ispyoo")).knownFamily)
        assertEquals("mSpy", det.assess(facts("com.eyezy.android")).knownFamily)
        assertNull(det.assess(facts("com.whatsapp")).knownFamily)
    }

    @Test fun `known signing certificate matches regardless of case or colons`() {
        val cert = db.certs.first()
        val withColons = cert.certSha1.uppercase().chunked(2).joinToString(":")
        val a = det.assess(facts("com.example.renamed", certs = setOf(withColons)))
        assertNotNull(a.knownFamily)
        assertEquals(cert.family, a.knownFamily)
        assertEquals("certificate", a.knownMatchKind)
        assertTrue(a.flagged)
    }

    @Test fun `system apps are never matched against the list`() {
        assertNull(det.assess(facts("com.lsdroid.cerberus", system = true)).knownFamily)
        assertFalse(det.assess(facts("com.lsdroid.cerberus", system = true)).flagged)
    }

    @Test fun `manifest marks stalkerware list as non-seed and bumps version`() {
        val m = TestAssets.manifest
        assertEquals("2026.10.2", m.version)
        assertFalse(m.files.first { it.name == "stalkerware.json" }.seed)
        assertTrue(m.files.first { it.name == "signatures.json" }.seed)
    }
}
