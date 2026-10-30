package com.biofield.securitymanager.data.repo

import android.content.Context
import android.net.Uri
import com.biofield.securitymanager.BuildConfig
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppDao
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.db.FindingDao
import com.biofield.securitymanager.data.db.PermissionDao
import com.biofield.securitymanager.data.db.ScanRunDao
import com.biofield.securitymanager.data.db.SmishingDao
import com.biofield.securitymanager.data.db.TrackerDao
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

/** JSON export of local history via SAF (the caller obtains the Uri with ACTION_CREATE_DOCUMENT). Also "delete all". */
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

    suspend fun writeTo(uri: Uri): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val content = buildExportJson()
            context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(content.toByteArray()) } ?: error("cannot open output")
        }
    }

    /** DPDP "delete all": wipes every local table and resets settings except onboarding. */
    suspend fun deleteAllLocalData() = withContext(Dispatchers.IO) {
        findingDao.clear(); scanRunDao.clear(); changeEventDao.clear(); permissionDao.clearEvents(); permissionDao.clearState()
        trackerDao.clear(); appDao.clear(); smishingDao.clear()
        val onboarding = settings.current().onboardingDone
        settings.clearAll()
        settings.setOnboardingDone(onboarding)
    }
}
