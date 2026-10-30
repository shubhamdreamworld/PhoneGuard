package com.biofield.securitymanager.data.assets

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Loads the bundled JSON database from `assets/db/` exactly once per process, off the main thread.
 * Local-only: these files ship inside the APK and refresh only via app updates.
 */
@Singleton
class BundledDatabaseLoader @Inject constructor(@ApplicationContext private val context: Context) {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val mutex = Mutex()
    @Volatile private var cached: BundledDatabase? = null

    suspend fun get(): BundledDatabase {
        cached?.let { return it }
        return mutex.withLock {
            cached ?: withContext(Dispatchers.IO) { load() }.also { cached = it }
        }
    }

    private fun load(): BundledDatabase {
        fun read(name: String): String = context.assets.open("db/$name").bufferedReader().use { it.readText() }
        return BundledDatabase(
            manifest = json.decodeFromString(read("manifest.json")),
            signatures = json.decodeFromString(read("signatures.json")),
            trackers = json.decodeFromString(read("trackers.json")),
            scamRules = json.decodeFromString(read("scam_rules.json")),
            brands = json.decodeFromString(read("brands_in.json")),
            stalkerware = json.decodeFromString(read("stalkerware.json")),
            lexicon = json.decodeFromString(read("smishing_lexicon.json")),
            urlHeuristics = json.decodeFromString(read("url_heuristics.json")),
            permissionExplanations = json.decodeFromString(read("permission_explanations.json")),
        )
    }

    companion object {
        /** Age in days of the bundled database, computed from the manifest's `builtAt` (ISO date). */
        fun ageDays(builtAt: String, today: LocalDate = LocalDate.now()): Long? = try {
            ChronoUnit.DAYS.between(LocalDate.parse(builtAt), today).coerceAtLeast(0)
        } catch (_: DateTimeParseException) {
            null
        }
    }
}
