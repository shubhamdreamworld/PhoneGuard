package com.biofield.securitymanager

import com.biofield.securitymanager.engine.aggregate.StatusAggregator
import com.biofield.securitymanager.engine.checks.SecurityPatchAge
import com.biofield.securitymanager.engine.dex.DexStringScanner
import com.biofield.securitymanager.engine.dex.TrackerMatcher
import com.biofield.securitymanager.engine.inventory.InstallSourceResolver
import com.biofield.securitymanager.engine.permissions.PermissionChangeKind
import com.biofield.securitymanager.engine.permissions.PermissionGroups
import com.biofield.securitymanager.engine.permissions.PermissionSnapshot
import com.biofield.securitymanager.engine.permissions.SnapshotDiffer
import com.biofield.securitymanager.engine.permissions.UsageStatsReader
import com.biofield.securitymanager.engine.rules.AppFacts
import com.biofield.securitymanager.engine.signatures.SignatureMatcher
import com.biofield.securitymanager.engine.stalkerware.StalkerwareDetector
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.HarmCategory
import com.biofield.securitymanager.model.HomeStatus
import com.biofield.securitymanager.model.Severity
import com.biofield.securitymanager.work.WorkScheduler
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.time.LocalDate
import java.time.LocalDateTime

class SecurityPatchAgeTest {
    private val today = LocalDate.of(2026, 10, 23)

    @Test fun `age and levels`() {
        assertEquals(0L, SecurityPatchAge.ageDays("2026-10-23", today))
        assertEquals(SecurityPatchAge.Level.OK, SecurityPatchAge.level(SecurityPatchAge.ageDays("2026-09-05", today)))
        assertEquals(SecurityPatchAge.Level.ATTENTION, SecurityPatchAge.level(SecurityPatchAge.ageDays("2026-06-01", today)))
        assertEquals(SecurityPatchAge.Level.CRITICAL, SecurityPatchAge.level(SecurityPatchAge.ageDays("2025-01-01", today)))
        assertEquals(SecurityPatchAge.Level.UNKNOWN, SecurityPatchAge.level(SecurityPatchAge.ageDays("garbage", today)))
        assertNull(SecurityPatchAge.ageDays(null, today))
        assertNull(SecurityPatchAge.ageDays("", today))
    }

    @Test fun `year-month only patch strings are accepted`() {
        assertEquals(22L, SecurityPatchAge.ageDays("2026-10", today))
    }

    @Test fun `future dates clamp to zero`() {
        assertEquals(0L, SecurityPatchAge.ageDays("2027-01-01", today))
    }

    @Test fun `db age`() {
        assertEquals(10L, BundledDatabaseLoader.ageDays("2026-10-13", today))
        assertNull(BundledDatabaseLoader.ageDays("soon", today))
    }
}

class StatusAggregatorTest {
    private fun r(id: String, status: CheckStatus, sev: Severity, conf: Float? = null, ts: Long = 0, pkg: String? = null) =
        CheckResult(id, status, sev, HarmCategory.MONEY, confidence = conf, timestamp = ts, packageName = pkg)

    @Test fun `empty is unknown`() = assertEquals(HomeStatus.UNKNOWN, StatusAggregator.homeStatus(emptyList()))

    @Test fun `all pass or unavailable is good`() {
        val list = listOf(r("a", CheckStatus.PASS, Severity.INFO), r("b", CheckStatus.UNAVAILABLE, Severity.INFO), r("c", CheckStatus.ERROR, Severity.INFO))
        assertEquals(HomeStatus.GOOD, StatusAggregator.homeStatus(list))
        assertEquals(0, StatusAggregator.topFindings(list).size)
    }

    @Test fun `attention and critical`() {
        assertEquals(HomeStatus.NEEDS_ATTENTION, StatusAggregator.homeStatus(listOf(r("a", CheckStatus.ATTENTION, Severity.LOW))))
        assertEquals(HomeStatus.NEEDS_ATTENTION, StatusAggregator.homeStatus(listOf(r("a", CheckStatus.ATTENTION, Severity.HIGH))))
        assertEquals(HomeStatus.CRITICAL, StatusAggregator.homeStatus(listOf(r("a", CheckStatus.ATTENTION, Severity.LOW), r("b", CheckStatus.ATTENTION, Severity.CRITICAL))))
        // INFO-severity attention is not actionable
        assertEquals(HomeStatus.GOOD, StatusAggregator.homeStatus(listOf(r("a", CheckStatus.ATTENTION, Severity.INFO))))
    }

    @Test fun `top three ordering is severity then confidence then recency`() {
        val list = listOf(
            r("low", CheckStatus.ATTENTION, Severity.LOW, ts = 10),
            r("high_old", CheckStatus.ATTENTION, Severity.HIGH, conf = 0.9f, ts = 1),
            r("high_new", CheckStatus.ATTENTION, Severity.HIGH, conf = 0.9f, ts = 5),
            r("crit", CheckStatus.ATTENTION, Severity.CRITICAL, conf = 0.5f),
            r("pass", CheckStatus.PASS, Severity.INFO),
            r("high_lowconf", CheckStatus.ATTENTION, Severity.HIGH, conf = 0.2f, ts = 9),
        )
        assertEquals(listOf("crit", "high_new", "high_old"), StatusAggregator.topFindings(list).map { it.checkId })
        val c = StatusAggregator.counts(list)
        assertEquals(1, c.pass); assertEquals(5, c.attention); assertEquals(1, c.critical); assertEquals(0, c.unavailable)
    }
}

class SnapshotDifferTest {
    private fun snap(vararg e: Triple<String, String, Boolean>) = PermissionSnapshot(e.associate { (it.first to it.second) to it.third })

    @Test fun `granted revoked added removed`() {
        val old = snap(Triple("a", "CAMERA", false), Triple("a", "SMS", true), Triple("b", "LOC", true), Triple("c", "MIC", false))
        val new = snap(Triple("a", "CAMERA", true), Triple("a", "SMS", false), Triple("b", "LOC", true), Triple("d", "CONTACTS", false), Triple("d", "SMS", true))
        val d = SnapshotDiffer.diff(old, new)
        fun kind(p: String, perm: String) = d.first { it.packageName == p && it.permission == perm }.kind
        assertEquals(PermissionChangeKind.GRANTED, kind("a", "CAMERA"))
        assertEquals(PermissionChangeKind.REVOKED, kind("a", "SMS"))
        assertEquals(PermissionChangeKind.REMOVED, kind("c", "MIC"))
        assertEquals(PermissionChangeKind.ADDED, kind("d", "CONTACTS"))
        assertEquals(PermissionChangeKind.GRANTED, kind("d", "SMS"))
        assertTrue(d.none { it.packageName == "b" })
        assertEquals(5, d.size)
    }

    @Test fun `partial diff does not report removals`() {
        val old = snap(Triple("a", "CAMERA", true), Triple("z", "SMS", true))
        val new = snap(Triple("a", "CAMERA", true))
        assertTrue(SnapshotDiffer.diff(old, new, trackRemovedPackages = false).isEmpty())
    }

    @Test fun `identical snapshots produce nothing`() {
        val s = snap(Triple("a", "CAMERA", true))
        assertTrue(SnapshotDiffer.diff(s, s).isEmpty())
    }
}

class DexStringScannerTest {
    private val matcher = TrackerMatcher(TestAssets.trackers)

    private fun dexLike(vararg descriptors: String): ByteArray {
        val filler = ByteArray(1000) { (it % 251).toByte() }
        val out = java.io.ByteArrayOutputStream()
        out.write(filler)
        for (d in descriptors) { out.write(d.toByteArray(Charsets.US_ASCII)); out.write(0); out.write(filler) }
        return out.toByteArray()
    }

    @Test fun `matches descriptors and reports tracker`() = runTest {
        val scanner = DexStringScanner(mapOf("fb" to "com.facebook.appevents", "adj" to "com.adjust.sdk"))
        val found = HashMap<String, String>()
        scanner.scanStream(ByteArrayInputStream(dexLike("Lcom/facebook/appevents/AppEventsLogger;", "Lcom/adjuster/Foo;")), found, 256)
        assertEquals(setOf("fb"), found.keys)
    }

    @Test fun `matches across chunk boundary`() = runTest {
        val scanner = DexStringScanner(mapOf("mp" to "com.mixpanel.android"))
        val desc = "Lcom/mixpanel/android/mpmetrics/MixpanelAPI;".toByteArray()
        val chunk = 64
        // place the descriptor so it straddles a chunk boundary
        val prefix = ByteArray(chunk - 10) { 'x'.code.toByte() }
        val data = prefix + desc + ByteArray(50) { 'y'.code.toByte() }
        val found = HashMap<String, String>()
        scanner.scanStream(ByteArrayInputStream(data), found, chunk)
        assertEquals(setOf("mp"), found.keys)
    }

    @Test fun `tracker db has sources and prefixes`() {
        assertTrue(TestAssets.trackers.trackers.size >= 30)
        for (t in TestAssets.trackers.trackers) {
            assertTrue(t.id, t.source.startsWith("https://"))
            assertTrue(t.id, t.prefixes.isNotEmpty())
        }
        assertEquals(TestAssets.trackers.trackers.size, TestAssets.trackers.trackers.map { it.id }.toSet().size)
    }

    @Test fun `unknown apk path returns empty`() = runTest {
        assertTrue(matcher.scan("/definitely/not/here.apk").isEmpty())
    }

    @Test fun `pattern ending exactly at a chunk boundary is not a false positive`() = runTest {
        // "Lcom/adjust/sdk" is 15 bytes; place it so its last byte is the last byte of the first chunk and the
        // very next byte (first byte of the next chunk) is a letter -> "Lcom/adjust/sdkx" must NOT match.
        val scanner = DexStringScanner(mapOf("adj" to "com.adjust.sdk"))
        val chunk = 64
        val data = ByteArray(chunk - 15) { 'x'.code.toByte() } + "Lcom/adjust/sdkx/Foo;".toByteArray() + ByteArray(40) { 'y'.code.toByte() }
        val found = HashMap<String, String>()
        scanner.scanStream(ByteArrayInputStream(data), found, chunk)
        assertTrue(found.isEmpty())
        // ...while the genuine descriptor at the same position is found.
        val good = ByteArray(chunk - 15) { 'x'.code.toByte() } + "Lcom/adjust/sdk/Foo;".toByteArray() + ByteArray(40) { 'y'.code.toByte() }
        scanner.scanStream(ByteArrayInputStream(good), found, chunk)
        assertEquals(setOf("adj"), found.keys)
    }

    @Test fun `pattern at the very end of the stream is found`() = runTest {
        val scanner = DexStringScanner(mapOf("adj" to "com.adjust.sdk"))
        val found = HashMap<String, String>()
        scanner.scanStream(ByteArrayInputStream(ByteArray(100) { 'x'.code.toByte() } + "Lcom/adjust/sdk".toByteArray()), found, 64)
        assertEquals(setOf("adj"), found.keys)
    }

    @Test fun `scans classes2 dex and split apks`() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("pg-apk").toFile()
        try {
            fun zip(name: String, entries: Map<String, ByteArray>): String {
                val f = java.io.File(dir, name)
                java.util.zip.ZipOutputStream(f.outputStream()).use { z ->
                    for ((n, b) in entries) { z.putNextEntry(java.util.zip.ZipEntry(n)); z.write(b); z.closeEntry() }
                }
                return f.absolutePath
            }
            val base = zip("base.apk", mapOf(
                "classes.dex" to dexLike("Lcom/example/App;"),
                "classes2.dex" to dexLike("Lcom/facebook/appevents/AppEventsLogger;"),
                "assets/classes.dex" to dexLike("Lcom/adjust/sdk/Adjust;"), // not a root dex entry: ignored
            ))
            val split = zip("split_feature.apk", mapOf("classes.dex" to dexLike("Lcom/mixpanel/android/mpmetrics/MixpanelAPI;")))
            val baseOnly = matcher.scan(base).map { it.tracker.id }.toSet()
            assertEquals(setOf("facebook_analytics"), baseOnly)
            val all = matcher.scan(listOf(base, split, java.io.File(dir, "missing.apk").absolutePath)).map { it.tracker.id }.toSet()
            assertEquals(setOf("facebook_analytics", "mixpanel"), all)
            // a non-zip file is skipped, not thrown
            val junk = java.io.File(dir, "junk.apk").apply { writeBytes(ByteArray(300) { 7 }) }.absolutePath
            assertEquals(setOf("mixpanel"), matcher.scan(listOf(junk, split)).map { it.tracker.id }.toSet())
        } finally {
            dir.deleteRecursively()
        }
    }
}

class MiscEngineTest {
    @Test fun `install source categories`() {
        assertEquals("PLAY", InstallSourceResolver.categoryOf("com.android.vending", false))
        assertEquals("MESSAGING", InstallSourceResolver.categoryOf("com.whatsapp", false))
        assertEquals("BROWSER", InstallSourceResolver.categoryOf("com.android.chrome", false))
        assertEquals("OEM_STORE", InstallSourceResolver.categoryOf("com.sec.android.app.samsungapps", false))
        assertEquals("PACKAGE_INSTALLER", InstallSourceResolver.categoryOf("com.google.android.packageinstaller", false))
        assertEquals("SYSTEM", InstallSourceResolver.categoryOf(null, true))
        assertEquals("ADB", InstallSourceResolver.categoryOf(null, false))
        assertEquals("UNKNOWN", InstallSourceResolver.categoryOf("com.some.thing", false))
        assertTrue(InstallSourceResolver.isStore("PLAY")); assertFalse(InstallSourceResolver.isStore("BROWSER"))
    }

    @Test fun `permission groups map dangerous permissions`() {
        val g = PermissionGroups(TestAssets.permissionExplanations)
        assertEquals("sms", g.groupOf("android.permission.READ_SMS"))
        assertEquals("location", g.groupOf("android.permission.ACCESS_BACKGROUND_LOCATION"))
        assertNull(g.groupOf("android.permission.INTERNET"))
        val grouped = g.dangerousOf(listOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.VIBRATE"))
        assertEquals(setOf("camera", "microphone"), grouped.keys)
        for (grp in TestAssets.permissionExplanations.groups) assertTrue(grp.id, grp.scope.hi != grp.scope.en)
    }

    @Test fun `usage unused threshold`() {
        val now = 1_000_000_000_000L
        assertTrue(UsageStatsReader.isUnused(null, now))
        assertTrue(UsageStatsReader.isUnused(now - 31L * 86_400_000, now))
        assertFalse(UsageStatsReader.isUnused(now - 2L * 86_400_000, now))
    }

    @Test fun `signature seed is empty but valid`() {
        val m = SignatureMatcher(TestAssets.signatures)
        assertTrue(m.isEmpty)
        assertNull(m.matchHash("00"))
        assertNull(m.matchPackageCert("com.x", listOf("ab")))
        assertTrue(TestAssets.signatures.seed)
    }

    @Test fun `stalkerware heuristic scores combination not single trait`() {
        val det = StalkerwareDetector(TestAssets.stalkerware)
        fun facts(hidden: Boolean, admin: Boolean, a11y: Boolean, perms: Set<String>, store: Boolean, system: Boolean = false) = AppFacts(
            "p", "l", if (store) "PLAY" else "FILE_MANAGER", null, system, !store && !system, perms, perms, false, a11y, admin, !hidden, 34, false, 50,
        )
        assertFalse(det.assess(facts(false, false, false, setOf("android.permission.ACCESS_FINE_LOCATION"), store = true)).flagged)
        val spy = det.assess(facts(true, true, true, setOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_SMS", "android.permission.RECORD_AUDIO"), store = false))
        assertTrue(spy.flagged)
        assertTrue(spy.matchedSignals.contains("hiddenLauncherIcon"))
        assertFalse(det.assess(facts(true, true, true, setOf("android.permission.READ_SMS"), store = false, system = true)).flagged)
        assertFalse(det.isSeed) // populated from the Echap list since 1.2.0
    }

    @Test fun `work scheduler delay until hour`() {
        val now = LocalDateTime.of(2026, 10, 23, 10, 0)
        assertEquals(17L * 60, WorkScheduler.delayUntil(3, now).toMinutes())
        assertEquals(5L * 60, WorkScheduler.delayUntil(15, now).toMinutes())
        assertEquals(24L * 60, WorkScheduler.delayUntil(10, now).toMinutes())
    }

    @Test fun `manifest lists every bundled file`() {
        val names = TestAssets.manifest.files.map { it.name }.toSet()
        assertEquals(setOf("signatures.json", "trackers.json", "scam_rules.json", "brands_in.json", "stalkerware.json", "smishing_lexicon.json", "url_heuristics.json", "permission_explanations.json"), names)
        assertTrue(TestAssets.manifest.files.first { it.name == "signatures.json" }.seed)
    }
}
