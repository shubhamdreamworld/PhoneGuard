package com.biofield.securitymanager.engine.dex

import com.biofield.securitymanager.data.assets.TrackerDb
import com.biofield.securitymanager.data.assets.TrackerSignature

data class TrackerHit(val tracker: TrackerSignature, val matchedPrefix: String)

/** Wraps [DexStringScanner] with the bundled tracker signatures. */
class TrackerMatcher(private val db: TrackerDb) {
    private val patternToTracker: Map<String, TrackerSignature>
    private val scanner: DexStringScanner

    init {
        val patterns = LinkedHashMap<String, String>()
        val map = HashMap<String, TrackerSignature>()
        for (t in db.trackers) t.prefixes.forEachIndexed { i, p ->
            val id = "${t.id}#$i"
            patterns[id] = p
            map[id] = t
        }
        patternToTracker = map
        scanner = DexStringScanner(patterns)
    }

    suspend fun scan(apkPath: String): List<TrackerHit> = scan(listOf(apkPath))

    /** Scans the base APK plus any split APKs of one app and merges the hits. */
    suspend fun scan(apkPaths: List<String>): List<TrackerHit> {
        val found = scanner.scanApks(apkPaths)
        return found.entries.mapNotNull { (id, desc) -> patternToTracker[id]?.let { TrackerHit(it, desc.removePrefix("L").replace('/', '.')) } }
            .distinctBy { it.tracker.id }
            .sortedBy { it.tracker.name }
    }
}
