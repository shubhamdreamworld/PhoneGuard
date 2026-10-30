package com.biofield.securitymanager.data.assets

import kotlinx.serialization.Serializable

@Serializable
data class LocalizedText(val en: String, val hi: String = en) {
    fun get(lang: String): String = if (lang.startsWith("hi")) hi else en
}

@Serializable
data class DbManifest(
    val version: String,
    val builtAt: String,
    val schemaVersion: Int = 1,
    val note: String = "",
    val files: List<DbFile> = emptyList(),
)

@Serializable
data class DbFile(val name: String, val kind: String, val version: String, val seed: Boolean = false)

@Serializable
data class SignatureDb(
    val schemaVersion: Int = 1,
    val seed: Boolean = true,
    val hashes: List<HashSignature> = emptyList(),
    val packageCertPairs: List<PackageCertSignature> = emptyList(),
) {
    val entryCount: Int get() = hashes.size + packageCertPairs.size
}

@Serializable
data class HashSignature(val sha256: String, val family: String, val severity: String = "CRITICAL", val source: String)

@Serializable
data class PackageCertSignature(val packageName: String, val certSha256: String, val family: String, val severity: String = "CRITICAL", val source: String)

@Serializable
data class TrackerDb(val schemaVersion: Int = 1, val trackers: List<TrackerSignature> = emptyList())

@Serializable
data class TrackerSignature(
    val id: String,
    val name: String,
    val category: String,
    val prefixes: List<String>,
    val source: String,
)

@Serializable
data class ScamRulesDb(val schemaVersion: Int = 1, val rules: List<ScamRule> = emptyList())

@Serializable
data class ScamRule(
    val id: String,
    val severity: String,
    val harm: String = "MONEY",
    val conditions: List<RuleCondition> = emptyList(),
    val requiresAnyRule: List<String> = emptyList(),
    val explanation: LocalizedText,
    val evidence: LocalizedText,
)

@Serializable
data class RuleCondition(
    val fact: String,
    val equals: Boolean? = null,
    val anyOf: List<String>? = null,
    val lessThan: Int? = null,
    val greaterThan: Int? = null,
)

@Serializable
data class BrandDb(val schemaVersion: Int = 1, val brands: List<Brand> = emptyList(), val genericKeywords: GenericKeywords = GenericKeywords())

@Serializable
data class GenericKeywords(val note: String = "", val keywords: List<String> = emptyList())

@Serializable
data class Brand(
    val id: String,
    val name: String,
    val category: String,
    val keywords: List<String> = emptyList(),
    val officialPackages: List<String> = emptyList(),
    val domains: List<String> = emptyList(),
)

@Serializable
data class StalkerwareDb(
    val schemaVersion: Int = 1,
    val seed: Boolean = true,
    val packages: List<StalkerwarePackage> = emptyList(),
    val heuristic: StalkerwareHeuristic = StalkerwareHeuristic(),
) {
    val entryCount: Int get() = packages.size
}

@Serializable
data class StalkerwarePackage(val packageName: String, val family: String, val source: String)

@Serializable
data class StalkerwareHeuristic(val minScore: Int = 4, val weights: Map<String, Int> = emptyMap(), val description: String = "")

@Serializable
data class LexiconDb(
    val schemaVersion: Int = 1,
    val categories: Map<String, LocalizedText> = emptyMap(),
    val terms: List<LexiconTerm> = emptyList(),
    val safeHints: SafeHints = SafeHints(),
)

@Serializable
data class LexiconTerm(val t: String, val w: Int, val cat: String, val lang: String = "en")

@Serializable
data class SafeHints(val note: String = "", val terms: List<SafeTerm> = emptyList())

@Serializable
data class SafeTerm(val t: String, val w: Int)

@Serializable
data class UrlHeuristicsDb(
    val schemaVersion: Int = 1,
    val thresholds: Thresholds = Thresholds(),
    val weights: Map<String, Int> = emptyMap(),
    val maxLookalikeDistance: Int = 2,
    val minLookalikeLength: Int = 5,
    val manySubdomainsThreshold: Int = 3,
    val longUrlLength: Int = 90,
    val shorteners: List<String> = emptyList(),
    val suspiciousTlds: List<String> = emptyList(),
    val safeTlds: List<String> = emptyList(),
    val multiPartTlds: List<String> = emptyList(),
)

@Serializable
data class Thresholds(val suspicious: Int = 4, val likelyScam: Int = 8)

@Serializable
data class PermissionExplanationsDb(
    val schemaVersion: Int = 1,
    val groups: List<PermissionGroupInfo> = emptyList(),
    val specialAccess: List<SpecialAccessInfo> = emptyList(),
)

@Serializable
data class PermissionGroupInfo(
    val id: String,
    val name: LocalizedText,
    val permissions: List<String>,
    val scope: LocalizedText,
    val whyItMatters: LocalizedText,
)

@Serializable
data class SpecialAccessInfo(val id: String, val name: LocalizedText, val scope: LocalizedText)

/** Everything loaded from assets/db, parsed once per process. */
data class BundledDatabase(
    val manifest: DbManifest,
    val signatures: SignatureDb,
    val trackers: TrackerDb,
    val scamRules: ScamRulesDb,
    val brands: BrandDb,
    val stalkerware: StalkerwareDb,
    val lexicon: LexiconDb,
    val urlHeuristics: UrlHeuristicsDb,
    val permissionExplanations: PermissionExplanationsDb,
)
