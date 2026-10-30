package com.biofield.securitymanager.data.repo

import com.biofield.securitymanager.BuildConfig
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppEntity
import com.biofield.securitymanager.data.db.AppTrackerEntity
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.db.FindingDao
import com.biofield.securitymanager.data.db.ScanRunDao
import com.biofield.securitymanager.data.db.ScanRunEntity
import com.biofield.securitymanager.data.db.TrackerDao
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.engine.aggregate.StatusAggregator
import com.biofield.securitymanager.engine.checks.CheckIds
import com.biofield.securitymanager.engine.checks.DeviceCheckRegistry
import com.biofield.securitymanager.engine.dex.TrackerMatcher
import com.biofield.securitymanager.engine.rules.TriageModel
import com.biofield.securitymanager.engine.rules.TriageVerdict
import com.biofield.securitymanager.engine.signatures.ApkHasher
import com.biofield.securitymanager.engine.signatures.SignatureMatcher
import com.biofield.securitymanager.engine.stalkerware.StalkerwareDetector
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.Evidence
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.model.HarmCategory
import com.biofield.securitymanager.model.Severity
import com.biofield.securitymanager.notify.Notifications
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.coroutines.coroutineContext

object ScanTrigger { const val MANUAL = "MANUAL"; const val SCHEDULED = "SCHEDULED"; const val ON_INSTALL = "ON_INSTALL" }

data class ScanOutcome(val runId: Long, val newFindings: List<CheckResult>, val resolved: Int, val cancelled: Boolean)

/**
 * Orchestrates a full scan: device checks -> inventory refresh -> per-app analysis (triage, signatures,
 * stalkerware heuristic, tracker scan) -> persistence -> diff against previous findings -> notification.
 * Everything runs on Dispatchers.IO and is cooperatively cancellable.
 */
@Singleton
class ScanRepository @Inject constructor(
    private val deviceChecks: DeviceCheckRegistry,
    private val inventory: AppInventoryRepository,
    private val triageModel: TriageModel,
    private val loader: BundledDatabaseLoader,
    private val scanRunDao: ScanRunDao,
    private val findingDao: FindingDao,
    private val trackerDao: TrackerDao,
    private val changeEventDao: ChangeEventDao,
    private val mapper: FindingMapper,
    private val settings: SettingsRepository,
    private val stateHolder: ScanStateHolder,
    private val notifications: Notifications,
) {
    private val scanMutex = Mutex()

    /**
     * Language for rule evidence rendered at scan time. The explicit in-app choice wins: on API < 33 the AppCompat
     * per-app locale is applied when an Activity is created, so `Locale.getDefault()` inside a WorkManager process
     * may still be the system locale (review item 7).
     */
    private suspend fun lang(): String {
        val chosen = settings.current().language
        return if (chosen == "system") Locale.getDefault().language else chosen
    }

    /**
     * @param trackerBudgetMillis optional wall-clock budget, measured from scan start, after which the tracker phase
     * stops scanning further APKs. Used by the WorkManager path (10-minute worker limit): apps left unscanned keep
     * `trackerScanAt = 0` and are picked up by the next scan, so the work is resumable. Findings are unaffected.
     */
    suspend fun runFullScan(trigger: String, trackerBudgetMillis: Long? = null): ScanOutcome = withContext(Dispatchers.IO) {
        if (!scanMutex.tryLock()) throw IllegalStateException("scan already running")
        try {
            runLocked(trigger, trackerBudgetMillis)
        } finally {
            scanMutex.unlock()
        }
    }

    private suspend fun runLocked(trigger: String, trackerBudgetMillis: Long?): ScanOutcome {
        val db = loader.get()
        val startedAt = System.currentTimeMillis()
        val trackerDeadline = trackerBudgetMillis?.let { startedAt + it }
        scanRunDao.cancelStale(startedAt)
        val runId = scanRunDao.insert(ScanRunEntity(startedAt = startedAt, trigger = trigger, status = "RUNNING", dbVersion = db.manifest.version))
        val results = ArrayList<CheckResult>()
        var appsScanned = 0
        try {
            // 1. Device checks
            stateHolder.update(ScanState.Running(ScanStep.DEVICE_CHECKS, 0, deviceChecks.checks.size, ""))
            results += deviceChecks.runAll { done, total, id -> stateHolder.update(ScanState.Running(ScanStep.DEVICE_CHECKS, done, total, id)) }
            results += dbFreshnessResult(db.manifest.builtAt, db.manifest.version)

            // 2. Inventory
            stateHolder.update(ScanState.Running(ScanStep.INVENTORY, 0, 0, ""))
            inventory.refreshAll { done, total, label -> stateHolder.update(ScanState.Running(ScanStep.INVENTORY, done, total, label)) }
            val apps = inventory.getApps()
            appsScanned = apps.size

            // 3. Per-app analysis
            val userApps = apps.filter { !it.isSystem }
            val sigMatcher = SignatureMatcher(db.signatures)
            val stalkerware = StalkerwareDetector(db.stalkerware)
            userApps.forEachIndexed { i, app ->
                coroutineContext.ensureActive()
                stateHolder.update(ScanState.Running(ScanStep.APP_ANALYSIS, i + 1, userApps.size, app.label))
                results += analyzeApp(app, sigMatcher, stalkerware)
            }

            // 4. Tracker scan (streams classes*.dex; only re-scans apps updated since the last scan)
            val trackerMatcher = TrackerMatcher(db.trackers)
            for ((i, app) in userApps.withIndex()) {
                coroutineContext.ensureActive()
                if (trackerDeadline != null && System.currentTimeMillis() > trackerDeadline) break // resumed next run
                stateHolder.update(ScanState.Running(ScanStep.TRACKERS, i + 1, userApps.size, app.label))
                scanTrackers(app, trackerMatcher)
            }

            // 5. Persist and diff
            stateHolder.update(ScanState.Running(ScanStep.SAVING, 0, 0, ""))
            val outcome = persist(runId, startedAt, results, appsScanned, db.manifest.version, cancelled = false)
            settings.setLastScanAt(System.currentTimeMillis())
            if (outcome.newFindings.isNotEmpty() && settings.current().notificationsEnabled) notifications.notifyNewFindings(outcome.newFindings)
            stateHolder.update(ScanState.Finished(runId, outcome.newFindings.size, cancelled = false))
            return outcome
        } catch (e: CancellationException) {
            // Persist what we have as a cancelled run; previous "current" findings stay current.
            scanRunDao.upsert(ScanRunEntity(id = runId, startedAt = startedAt, finishedAt = System.currentTimeMillis(), trigger = trigger, status = "CANCELLED", appsScanned = appsScanned, dbVersion = db.manifest.version))
            stateHolder.update(ScanState.Finished(runId, 0, cancelled = true))
            throw e
        } catch (e: Exception) {
            scanRunDao.upsert(ScanRunEntity(id = runId, startedAt = startedAt, finishedAt = System.currentTimeMillis(), trigger = trigger, status = "FAILED", appsScanned = appsScanned, dbVersion = db.manifest.version))
            stateHolder.update(ScanState.Failed(e.javaClass.simpleName + (e.message?.let { ": $it" } ?: "")))
            throw e
        }
    }

    /** App-level checks for one app. Also used by the on-install path and "Verify again". */
    suspend fun analyzeApp(app: AppEntity, sigMatcher: SignatureMatcher? = null, stalkerware: StalkerwareDetector? = null): List<CheckResult> {
        val db = loader.get()
        val sm = sigMatcher ?: SignatureMatcher(db.signatures)
        val sd = stalkerware ?: StalkerwareDetector(db.stalkerware)
        val out = mutableListOf<CheckResult>()
        val facts = inventory.factsOf(app)

        /*
         * PhoneGuard does not raise findings about itself.
         *
         * It is sideloaded and declares a NotificationListenerService to read
         * SMS for smishing checks, so it tripped its own
         * `sideload_notification_listener` rule and reported itself as
         * LIKELY_HARMFUL. That is noise, and worse, it teaches the owner that
         * red verdicts can be ignored — the habituation effect Vance et al.
         * (MIS Quarterly, 2025) show carries across warnings.
         *
         * It is still listed in the app inventory with its real permissions,
         * because a security tool that makes itself invisible behaves exactly
         * like the thing it is looking for. Only the verdict is suppressed.
         */
        if (app.packageName == BuildConfig.APPLICATION_ID) {
            inventory.updateTriage(app.packageName, TriageVerdict.NONE.name, emptyList())
            return out
        }

        // Triage (rule engine behind the TriageModel interface)
        val triage = triageModel.triage(facts, lang())
        inventory.updateTriage(app.packageName, triage.verdict.name, triage.fired.map { it.ruleId })
        if (triage.verdict != TriageVerdict.NONE) {
            val sev = triage.maxSeverity ?: Severity.LOW
            out += CheckResult(
                checkId = CheckIds.APP_TRIAGE,
                status = CheckStatus.ATTENTION,
                severity = sev,
                harm = runCatching { HarmCategory.valueOf(triage.fired.first().harm) }.getOrDefault(HarmCategory.MONEY),
                evidence = triage.fired.map { Evidence(it.ruleId, it.evidence, "scam_rules ${db.manifest.version}") } +
                    Evidence("install_source", app.installerPackage ?: app.installSource, "PackageManager"),
                confidence = triage.confidence,
                fixAction = if (sev >= Severity.HIGH) FixAction.Uninstall(app.packageName) else FixAction.OpenAppInfo(app.packageName),
                packageName = app.packageName,
                subject = app.label,
                detail = triage.fired.joinToString(",") { it.ruleId },
            )
        }

        // Known-bad signatures (seed database; usually empty)
        if (!sm.isEmpty) {
            val certs = app.certSha256.split(',').filter { it.isNotBlank() }
            val match = sm.matchPackageCert(app.packageName, certs) ?: sm.matchHash(runCatching { ApkHasher.sha256(app.sourceDir) }.getOrNull())
            if (match != null) out += CheckResult(
                checkId = CheckIds.APP_SIGNATURE, status = CheckStatus.ATTENTION, severity = Severity.CRITICAL, harm = HarmCategory.MONEY,
                evidence = listOf(Evidence("family", match.family, match.source), Evidence("match", match.kind)),
                confidence = 0.95f, fixAction = FixAction.Uninstall(app.packageName), packageName = app.packageName, subject = app.label,
            )
        }

        // Stalkerware: known package / signing certificate (Echap indicator list) plus the transparent heuristic
        val sa = sd.assess(facts)
        if (sa.flagged) out += CheckResult(
            checkId = CheckIds.APP_STALKERWARE, status = CheckStatus.ATTENTION,
            severity = if (sa.knownFamily != null) Severity.CRITICAL else Severity.HIGH, harm = HarmCategory.PRIVACY,
            evidence = (sa.knownFamily?.let { listOf(Evidence("known_family", "$it (${sa.knownType ?: "stalkerware"}, ${sa.knownMatchKind} match)", sa.knownSource ?: "")) } ?: emptyList()) +
                sa.matchedSignals.map { Evidence(it, "yes", "PackageManager") } + Evidence("score", "${sa.score} / ${sa.minScore}"),
            confidence = when { sa.knownMatchKind == "package" -> 0.95f; sa.knownMatchKind == "certificate" -> 0.9f; else -> 0.5f },
            fixAction = if (sa.knownFamily != null) FixAction.Uninstall(app.packageName) else FixAction.OpenAppInfo(app.packageName),
            packageName = app.packageName, subject = app.label,
            detail = (sa.knownFamily?.let { listOf("known:$it") } ?: emptyList()).plus(sa.matchedSignals).joinToString(","),
        )
        return out
    }

    suspend fun scanTrackers(app: AppEntity, matcher: TrackerMatcher? = null): Int {
        if (app.trackerScanAt >= app.lastUpdateTime && app.trackerScanAt > 0) return app.trackerCount
        val m = matcher ?: TrackerMatcher(loader.get().trackers)
        // Base APK plus split APKs: feature splits ship their own classes*.dex.
        val hits = try { m.scan(inventory.apkPaths(app)) } catch (e: CancellationException) { throw e } catch (_: Exception) { emptyList() }
        val now = System.currentTimeMillis()
        trackerDao.replaceForApp(app.packageName, hits.map { AppTrackerEntity(app.packageName, it.tracker.id, it.tracker.name, it.tracker.category, it.matchedPrefix, now) })
        inventory.updateTrackerScan(app.packageName, hits.size)
        return hits.size
    }

    private fun dbFreshnessResult(builtAt: String, version: String): CheckResult {
        val age = BundledDatabaseLoader.ageDays(builtAt)
        val ev = listOf(Evidence("version", version, "manifest.json"), Evidence("built", builtAt), Evidence("age_days", age?.toString() ?: "?"))
        return when {
            age == null -> CheckResult(CheckIds.DB_FRESHNESS, CheckStatus.UNAVAILABLE, Severity.INFO, HarmCategory.DEVICE, ev)
            age > 90 -> CheckResult(CheckIds.DB_FRESHNESS, CheckStatus.ATTENTION, Severity.LOW, HarmCategory.DEVICE, ev, fixAction = FixAction.OpenPlayStore)
            else -> CheckResult(CheckIds.DB_FRESHNESS, CheckStatus.PASS, Severity.INFO, HarmCategory.DEVICE, ev)
        }
    }

    private suspend fun persist(runId: Long, startedAt: Long, results: List<CheckResult>, appsScanned: Int, dbVersion: String, cancelled: Boolean): ScanOutcome {
        val now = System.currentTimeMillis()
        val previous = findingDao.getCurrent().map { mapper.toFinding(it) }
        val prevKeyed = previous.associateBy { key(it.result) }
        val prevAttention = previous.filter { it.result.status == CheckStatus.ATTENTION }.associateBy { key(it.result) }
        val newAttention = results.filter { it.status == CheckStatus.ATTENTION && it.severity >= Severity.LOW && key(it) !in prevAttention }
        val resolved = prevAttention.values.filter { p -> results.none { key(it) == key(p.result) && it.status == CheckStatus.ATTENTION } }

        findingDao.replaceCurrent(results.map { r -> mapper.toEntity(r, runId, current = true, firstSeenAt = prevKeyed[key(r)]?.takeIf { it.result.status == r.status }?.firstSeenAt ?: now) })

        val counts = StatusAggregator.counts(results)
        scanRunDao.upsert(
            ScanRunEntity(
                id = runId, startedAt = startedAt, finishedAt = now, trigger = scanRunDao.get(runId)?.trigger ?: ScanTrigger.MANUAL,
                status = if (cancelled) "CANCELLED" else "DONE", appsScanned = appsScanned, dbVersion = dbVersion,
                passCount = counts.pass, attentionCount = counts.attention, unavailableCount = counts.unavailable, criticalCount = counts.critical,
                newFindings = newAttention.size, resolvedFindings = resolved.size,
            ),
        )
        val events = mutableListOf<ChangeEventEntity>()
        newAttention.forEach { events += ChangeEventEntity(kind = ChangeKinds.FINDING_NEW, packageName = it.packageName, title = it.subject ?: it.checkId, detail = it.checkId + "|" + it.severity.name, at = now) }
        resolved.forEach { events += ChangeEventEntity(kind = ChangeKinds.FINDING_RESOLVED, packageName = it.result.packageName, title = it.result.subject ?: it.result.checkId, detail = it.result.checkId, at = now) }
        events += ChangeEventEntity(kind = ChangeKinds.SCAN_COMPLETED, packageName = null, title = appsScanned.toString(), detail = dbVersion, at = now)
        val lastDb = settings.current().lastDbVersionSeen
        if (lastDb != dbVersion) {
            events += ChangeEventEntity(kind = ChangeKinds.DB_VERSION, packageName = null, title = dbVersion, detail = lastDb.ifBlank { null }, at = now)
            settings.setLastDbVersionSeen(dbVersion)
        }
        changeEventDao.insertAll(events)
        pruneHistory()
        return ScanOutcome(runId, newAttention, resolved.size, cancelled)
    }

    private suspend fun pruneHistory() {
        val days = settings.current().retentionDays
        val before = System.currentTimeMillis() - days.toLong() * 24 * 60 * 60 * 1000
        scanRunDao.prune(before)
        findingDao.prune(before)
        changeEventDao.prune(before)
    }

    /** "Verify again" for one finding: re-runs only that check and replaces the current row. */
    suspend fun verifyAgain(findingId: Long): Finding? = withContext(Dispatchers.IO) {
        val row = findingDao.get(findingId) ?: return@withContext null
        val old = mapper.toFinding(row)
        val pkg = row.packageName
        val fresh: CheckResult? = if (pkg == null) {
            if (row.checkId == CheckIds.DB_FRESHNESS) { val m = loader.get().manifest; dbFreshnessResult(m.builtAt, m.version) } else deviceChecks.runOne(row.checkId)
        } else {
            val app = inventory.refreshOne(pkg)
            if (app == null) {
                // Uninstalled: the finding is resolved.
                CheckResult(row.checkId, CheckStatus.PASS, Severity.INFO, old.result.harm, listOf(Evidence("app", "uninstalled")), packageName = pkg, subject = row.subject)
            } else {
                analyzeApp(app).firstOrNull { it.checkId == row.checkId }
                    ?: CheckResult(row.checkId, CheckStatus.PASS, Severity.INFO, old.result.harm, listOf(Evidence("re-check", "no longer flagged")), packageName = pkg, subject = app.label)
            }
        }
        if (fresh == null) return@withContext old
        val now = System.currentTimeMillis()
        if (old.result.status == CheckStatus.ATTENTION && fresh.status != CheckStatus.ATTENTION) {
            changeEventDao.insert(ChangeEventEntity(kind = ChangeKinds.FINDING_RESOLVED, packageName = pkg, title = fresh.subject ?: fresh.checkId, detail = fresh.checkId, at = now))
        }
        findingDao.delete(findingId)
        val id = findingDao.insert(mapper.toEntity(fresh, row.runId, current = true, firstSeenAt = if (fresh.status == old.result.status) row.firstSeenAt else now))
        Finding(id, row.runId, fresh, row.firstSeenAt)
    }

    /** On-install path: refresh one package, triage it, and add/replace its current findings. */
    suspend fun analyzeInstalledPackage(pkg: String): List<CheckResult> = withContext(Dispatchers.IO) {
        val app = inventory.refreshOne(pkg) ?: return@withContext emptyList()
        if (app.isSystem) return@withContext emptyList()
        val results = analyzeApp(app)
        scanTrackers(app)
        val latestRun = scanRunDao.latestCompleted()?.id ?: return@withContext results
        val existing = findingDao.getCurrent().filter { it.packageName == pkg }
        existing.forEach { findingDao.delete(it.id) }
        val now = System.currentTimeMillis()
        findingDao.insertAll(results.map { mapper.toEntity(it, latestRun, current = true, firstSeenAt = now) })
        val newAttention = results.filter { it.status == CheckStatus.ATTENTION && it.severity >= Severity.LOW }
        if (newAttention.isNotEmpty()) {
            changeEventDao.insertAll(newAttention.map { ChangeEventEntity(kind = ChangeKinds.FINDING_NEW, packageName = pkg, title = it.subject ?: it.checkId, detail = it.checkId + "|" + it.severity.name, at = now) })
            if (settings.current().notificationsEnabled) notifications.notifyNewFindings(newAttention)
        }
        results
    }

    private fun key(r: CheckResult) = r.checkId + "|" + (r.packageName ?: "")
}
