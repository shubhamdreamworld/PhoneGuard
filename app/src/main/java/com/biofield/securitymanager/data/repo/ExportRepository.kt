package com.biofield.securitymanager.data.repo

import android.content.Context
import android.net.Uri
import com.biofield.securitymanager.BuildConfig
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppDao
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.db.FindingDao
import com.biofield.securitymanager.data.db.PermissionDao
import com.biofield.securitymanager.data.db.PermissionEventEntity
import com.biofield.securitymanager.data.db.ScanRunDao
import com.biofield.securitymanager.data.db.ScanRunEntity
import com.biofield.securitymanager.data.db.SmishingCheckEntity
import com.biofield.securitymanager.data.db.SmishingDao
import com.biofield.securitymanager.data.db.TrackerDao
import com.biofield.securitymanager.data.export.ExportCrypto
import com.biofield.securitymanager.data.export.ExportDecryptException
import com.biofield.securitymanager.data.export.ExportFormat
import com.biofield.securitymanager.data.export.ExportParseException
import com.biofield.securitymanager.data.export.ParsedExport
import com.biofield.securitymanager.data.prefs.SettingsRepository
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import javax.inject.Inject
import javax.inject.Singleton

/** Outcome of reading an export file, before anything is written to the database. */
sealed interface ImportPreview {
    data class Ready(val parsed: ParsedExport, val wasEncrypted: Boolean) : ImportPreview
    /** The file is an encrypted container and no (or the wrong) passphrase was supplied. */
    data class NeedsPassphrase(val wrongPassphrase: Boolean) : ImportPreview
    data class Invalid(val reason: String) : ImportPreview
}

data class ImportResult(val scanRuns: Int, val changeEvents: Int, val permissionEvents: Int, val smishingChecks: Int) {
    val total: Int get() = scanRuns + changeEvents + permissionEvents + smishingChecks
}

/**
 * JSON export of local history via SAF (the caller obtains the Uri with ACTION_CREATE_DOCUMENT), optionally wrapped
 * in a passphrase-encrypted container (AES-256-GCM, PBKDF2-HMAC-SHA256; see ExportCrypto), import of the history
 * tables from either form, and "delete all".
 */
@Singleton
class ExportRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val scanRunDao: ScanRunDao,
    private val findingDao: FindingDao,
    private val changeEventDao: ChangeEventDao,
    private val permissionDao: PermissionDao,
    private val appDao: AppDao,
    private val trackerDao: TrackerDao,
    private val smishingDao: SmishingDao,
    private val settings: SettingsRepository,
    private val loader: BundledDatabaseLoader,
) {
    private val json = Json { prettyPrint = true }

    suspend fun buildExportJson(): String = withContext(Dispatchers.IO) {
        val runs = scanRunDao.getAll()
        val root = buildJsonObject {
            put("app", "PhoneGuard")
            put("appVersion", BuildConfig.VERSION_NAME)
            put("exportedAt", System.currentTimeMillis())
            put("threatDatabaseVersion", loader.get().manifest.version)
            put("note", "Exported locally by the user. PhoneGuard holds no INTERNET permission; this file was never transmitted by the app.")
            put("scanRuns", buildJsonArray {
                for (r in runs) add(buildJsonObject {
                    put("id", r.id); put("startedAt", r.startedAt); put("finishedAt", r.finishedAt); put("trigger", r.trigger); put("status", r.status)
                    put("appsScanned", r.appsScanned); put("dbVersion", r.dbVersion); put("pass", r.passCount); put("attention", r.attentionCount)
                    put("unavailable", r.unavailableCount); put("critical", r.criticalCount); put("newFindings", r.newFindings); put("resolvedFindings", r.resolvedFindings)
                })
            })
            put("currentFindings", buildJsonArray {
                for (f in findingDao.getCurrent()) add(buildJsonObject {
                    put("checkId", f.checkId); put("packageName", f.packageName); put("subject", f.subject); put("status", f.status); put("severity", f.severity)
                    put("harm", f.harm); put("confidence", f.confidence); put("timestamp", f.timestamp); put("firstSeenAt", f.firstSeenAt)
                    put("evidence", runCatching { json.parseToJsonElement(f.evidenceJson) }.getOrDefault(JsonArray(emptyList())))
                    put("detail", f.detail)
                })
            })
            put("changeEvents", buildJsonArray {
                for (e in changeEventDao.getAll()) add(buildJsonObject {
                    put("kind", e.kind); put("packageName", e.packageName); put("title", e.title); put("detail", e.detail); put("at", e.at)
                })
            })
            put("permissionEvents", buildJsonArray {
                for (e in permissionDao.recentEvents(5000)) add(buildJsonObject {
                    put("packageName", e.packageName); put("permission", e.permission); put("event", e.event); put("at", e.at)
                })
            })
            put("apps", buildJsonArray {
                for (a in appDao.getAll()) add(buildJsonObject {
                    put("packageName", a.packageName); put("label", a.label); put("versionName", a.versionName); put("versionCode", a.versionCode)
                    put("installSource", a.installSource); put("installer", a.installerPackage); put("sideloaded", a.sideloaded); put("isSystem", a.isSystem)
                    put("firstInstallTime", a.firstInstallTime); put("lastUpdateTime", a.lastUpdateTime); put("targetSdk", a.targetSdk)
                    put("debuggable", a.debuggable); put("certSha256", a.certSha256); put("triageVerdict", a.triageVerdict); put("triageRules", a.triageRuleIds)
                    put("trackerCount", a.trackerCount)
                    put("grantedPermissions", JsonArray(a.grantedSet.map { JsonPrimitive(it) }))
                })
            })
            put("trackers", buildJsonArray {
                for (t in trackerDao.getAll()) add(buildJsonObject { put("packageName", t.packageName); put("tracker", t.trackerName); put("category", t.category); put("matched", t.matchedPrefix) })
            })
            put("smishingChecks", buildJsonArray {
                for (s in smishingDao.getAll()) add(buildJsonObject { put("textHash", s.textHash); put("verdict", s.verdict); put("score", s.score); put("source", s.source); put("at", s.at) })
            })
        }
        json.encodeToString(JsonObject.serializer(), root)
    }

    /**
     * Writes the export to [uri]. With a non-empty [passphrase] the JSON is wrapped in an encrypted container
     * (the default whenever the user types one); with null or blank it is written as plain JSON.
     */
    suspend fun writeTo(uri: Uri, passphrase: CharArray? = null): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val plain = buildExportJson().toByteArray(Charsets.UTF_8)
            val bytes = if (passphrase != null && passphrase.isNotEmpty()) ExportCrypto.encrypt(plain, passphrase) else plain
            context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: error("cannot open output")
        }.also { passphrase?.fill('\u0000') }
    }

    /** Reads and validates a file without writing anything; the UI shows the counts and asks for confirmation. */
    suspend fun preview(uri: Uri, passphrase: CharArray? = null): ImportPreview = withContext(Dispatchers.IO) {
        val bytes = try {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@withContext ImportPreview.Invalid("cannot open")
        } catch (e: Exception) {
            return@withContext ImportPreview.Invalid(e.message ?: "cannot open")
        }
        if (bytes.size > MAX_IMPORT_BYTES) return@withContext ImportPreview.Invalid("file too large")
        val encrypted = ExportCrypto.isEncrypted(bytes)
        val plain = if (encrypted) {
            if (passphrase == null || passphrase.isEmpty()) return@withContext ImportPreview.NeedsPassphrase(wrongPassphrase = false)
            try {
                ExportCrypto.decrypt(bytes, passphrase)
            } catch (_: ExportDecryptException) {
                return@withContext ImportPreview.NeedsPassphrase(wrongPassphrase = true)
            } finally {
                passphrase.fill('\u0000')
            }
        } else bytes
        try {
            ImportPreview.Ready(ExportFormat.parse(plain.toString(Charsets.UTF_8)), encrypted)
        } catch (e: ExportParseException) {
            ImportPreview.Invalid(e.message ?: "invalid")
        }
    }

    /**
     * Merges the history tables of [parsed] into the local database. Rows that already exist (same timestamp and
     * identifying fields) are skipped, so importing the same file twice is harmless. Apps, trackers and current
     * findings are not touched: they describe the phone as it is and the next scan rebuilds them.
     */
    suspend fun import(parsed: ParsedExport): ImportResult = withContext(Dispatchers.IO) {
        val existingRuns = scanRunDao.getAll().map { it.startedAt }.toHashSet()
        val runs = parsed.scanRuns.filter { it.startedAt !in existingRuns }.distinctBy { it.startedAt }.map {
            ScanRunEntity(
                startedAt = it.startedAt, finishedAt = it.finishedAt, trigger = it.trigger, status = if (it.status == "RUNNING") "CANCELLED" else it.status,
                appsScanned = it.appsScanned, dbVersion = it.dbVersion, passCount = it.pass, attentionCount = it.attention,
                unavailableCount = it.unavailable, criticalCount = it.critical, newFindings = it.newFindings, resolvedFindings = it.resolvedFindings,
            )
        }
        runs.forEach { scanRunDao.insert(it) }

        val existingChanges = changeEventDao.getAll().map { Triple(it.kind, it.at, it.title) }.toHashSet()
        val changes = parsed.changeEvents.filter { Triple(it.kind, it.at, it.title) !in existingChanges }.distinctBy { Triple(it.kind, it.at, it.title) }
            .map { ChangeEventEntity(kind = it.kind, packageName = it.packageName, title = it.title, detail = it.detail, at = it.at) }
        if (changes.isNotEmpty()) changeEventDao.insertAll(changes)

        val existingPerms = permissionDao.recentEvents(Int.MAX_VALUE).map { Triple(it.packageName, it.permission, it.at) }.toHashSet()
        val perms = parsed.permissionEvents.filter { Triple(it.packageName, it.permission, it.at) !in existingPerms }.distinctBy { Triple(it.packageName, it.permission, it.at) }
            .map { PermissionEventEntity(packageName = it.packageName, permission = it.permission, event = it.event, at = it.at) }
        if (perms.isNotEmpty()) permissionDao.insertEvents(perms)

        val existingChecks = smishingDao.getAll().map { it.textHash to it.at }.toHashSet()
        val checks = parsed.smishingChecks.filter { (it.textHash to it.at) !in existingChecks }.distinctBy { it.textHash to it.at }
            .map { SmishingCheckEntity(textHash = it.textHash, preview = "", verdict = it.verdict, score = it.score, reasonsJson = "[]", urlsJson = "[]", source = it.source, at = it.at) }
        checks.forEach { smishingDao.insert(it) }

        ImportResult(runs.size, changes.size, perms.size, checks.size)
    }

    /** DPDP "delete all": wipes every local table and resets settings except onboarding. */
    suspend fun deleteAllLocalData() = withContext(Dispatchers.IO) {
        findingDao.clear(); scanRunDao.clear(); changeEventDao.clear(); permissionDao.clearEvents(); permissionDao.clearState()
        trackerDao.clear(); appDao.clear(); smishingDao.clear()
        val onboarding = settings.current().onboardingDone
        settings.clearAll()
        settings.setOnboardingDone(onboarding)
    }

    companion object {
        /** A history export is a few hundred KB; refuse anything that could exhaust memory. */
        const val MAX_IMPORT_BYTES = 64 * 1024 * 1024
    }
}
