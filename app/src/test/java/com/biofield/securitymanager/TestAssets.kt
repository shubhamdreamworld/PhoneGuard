package com.biofield.securitymanager

import com.biofield.securitymanager.data.assets.BrandDb
import com.biofield.securitymanager.data.assets.DbManifest
import com.biofield.securitymanager.data.assets.LexiconDb
import com.biofield.securitymanager.data.assets.PermissionExplanationsDb
import com.biofield.securitymanager.data.assets.ScamRulesDb
import com.biofield.securitymanager.data.assets.SignatureDb
import com.biofield.securitymanager.data.assets.StalkerwareDb
import com.biofield.securitymanager.data.assets.TrackerDb
import com.biofield.securitymanager.data.assets.UrlHeuristicsDb
import kotlinx.serialization.json.Json
import java.io.File

/** Loads the real bundled JSON from src/main/assets so tests exercise the shipped data. */
object TestAssets {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private fun read(name: String): String {
        val candidates = listOf(File("src/main/assets/db/$name"), File("app/src/main/assets/db/$name"))
        val f = candidates.firstOrNull { it.exists() } ?: error("asset $name not found from ${File(".").absolutePath}")
        return f.readText()
    }
    val manifest: DbManifest by lazy { json.decodeFromString(read("manifest.json")) }
    val scamRules: ScamRulesDb by lazy { json.decodeFromString(read("scam_rules.json")) }
    val brands: BrandDb by lazy { json.decodeFromString(read("brands_in.json")) }
    val lexicon: LexiconDb by lazy { json.decodeFromString(read("smishing_lexicon.json")) }
    val urlHeuristics: UrlHeuristicsDb by lazy { json.decodeFromString(read("url_heuristics.json")) }
    val trackers: TrackerDb by lazy { json.decodeFromString(read("trackers.json")) }
    val signatures: SignatureDb by lazy { json.decodeFromString(read("signatures.json")) }
    val stalkerware: StalkerwareDb by lazy { json.decodeFromString(read("stalkerware.json")) }
    val permissionExplanations: PermissionExplanationsDb by lazy { json.decodeFromString(read("permission_explanations.json")) }
}
