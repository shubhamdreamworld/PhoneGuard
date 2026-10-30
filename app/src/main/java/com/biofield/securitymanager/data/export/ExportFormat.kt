package com.biofield.securitymanager.data.export

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.floatOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

/** One row of each history table as found in a PhoneGuard JSON export. Pure Kotlin so the parser is unit-tested. */
data class ImportedScanRun(
    val startedAt: Long, val finishedAt: Long?, val trigger: String, val status: String, val appsScanned: Int, val dbVersion: String,
    val pass: Int, val attention: Int, val unavailable: Int, val critical: Int, val newFindings: Int, val resolvedFindings: Int,
)

data class ImportedChangeEvent(val kind: String, val packageName: String?, val title: String, val detail: String?, val at: Long)

data class ImportedPermissionEvent(val packageName: String, val permission: String, val event: String, val at: Long)

data class ImportedSmishingCheck(val textHash: String, val verdict: String, val score: Int, val source: String, val at: Long)

data class ParsedExport(
    val appVersion: String,
    val exportedAt: Long,
    val threatDatabaseVersion: String,
    val scanRuns: List<ImportedScanRun>,
    val changeEvents: List<ImportedChangeEvent>,
    val permissionEvents: List<ImportedPermissionEvent>,
    val smishingChecks: List<ImportedSmishingCheck>,
) {
    val isEmpty: Boolean get() = scanRuns.isEmpty() && changeEvents.isEmpty() && permissionEvents.isEmpty() && smishingChecks.isEmpty()
}

class ExportParseException(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Reads the history tables back out of an export produced by `ExportRepository.buildExportJson()`.
 * Apps, trackers and current findings are a live cache of the phone and are rebuilt by the next scan, so they
 * are deliberately not restored. Rows with missing required fields are skipped rather than failing the import.
 */
object ExportFormat {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    fun parse(text: String): ParsedExport {
        val root = try {
            json.parseToJsonElement(text).jsonObject
        } catch (e: Exception) {
            throw ExportParseException("not a JSON object", e)
        }
        if (root["app"]?.jsonPrimitive?.contentOrNull != "PhoneGuard") throw ExportParseException("not a PhoneGuard export")
        fun arr(name: String): JsonArray = (root[name] as? JsonArray) ?: JsonArray(emptyList())
        fun JsonObject.str(k: String): String? = this[k]?.jsonPrimitive?.contentOrNull?.takeIf { it != "null" }
        fun JsonObject.long(k: String): Long? = this[k]?.jsonPrimitive?.longOrNull
        fun JsonObject.int(k: String): Int = this[k]?.jsonPrimitive?.intOrNull ?: 0

        val runs = arr("scanRuns").mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val startedAt = o.long("startedAt") ?: return@mapNotNull null
            ImportedScanRun(
                startedAt, o.long("finishedAt"), o.str("trigger") ?: "MANUAL", o.str("status") ?: "DONE", o.int("appsScanned"), o.str("dbVersion") ?: "",
                o.int("pass"), o.int("attention"), o.int("unavailable"), o.int("critical"), o.int("newFindings"), o.int("resolvedFindings"),
            )
        }
        val changes = arr("changeEvents").mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val kind = o.str("kind") ?: return@mapNotNull null
            val at = o.long("at") ?: return@mapNotNull null
            ImportedChangeEvent(kind, o.str("packageName"), o.str("title") ?: "", o.str("detail"), at)
        }
        val perms = arr("permissionEvents").mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            ImportedPermissionEvent(o.str("packageName") ?: return@mapNotNull null, o.str("permission") ?: return@mapNotNull null, o.str("event") ?: return@mapNotNull null, o.long("at") ?: return@mapNotNull null)
        }
        val smishing = arr("smishingChecks").mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            ImportedSmishingCheck(o.str("textHash") ?: return@mapNotNull null, o.str("verdict") ?: "NO_RED_FLAGS", o.int("score"), o.str("source") ?: "SHARE", o.long("at") ?: return@mapNotNull null)
        }
        return ParsedExport(
            appVersion = root.str("appVersion") ?: "?",
            exportedAt = root.long("exportedAt") ?: 0L,
            threatDatabaseVersion = root.str("threatDatabaseVersion") ?: "",
            scanRuns = runs, changeEvents = changes, permissionEvents = perms, smishingChecks = smishing,
        )
    }

    // Unused helpers kept private to the object so the serializer surface stays small.
    @Suppress("unused") private fun JsonObject.bool(k: String) = this[k]?.jsonPrimitive?.booleanOrNull
    @Suppress("unused") private fun JsonObject.float(k: String) = this[k]?.jsonPrimitive?.floatOrNull
    @Suppress("unused") private fun JsonObject.array(k: String) = this[k]?.jsonArray
}
