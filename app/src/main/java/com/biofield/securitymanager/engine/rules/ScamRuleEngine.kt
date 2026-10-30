package com.biofield.securitymanager.engine.rules

import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.assets.RuleCondition
import com.biofield.securitymanager.data.assets.ScamRule
import com.biofield.securitymanager.data.assets.ScamRulesDb
import com.biofield.securitymanager.model.Severity
import javax.inject.Inject
import javax.inject.Singleton

/** Pure, deterministic evaluation of `scam_rules.json` against [AppFacts]. */
class ScamRuleEngine(private val rules: ScamRulesDb) {

    fun evaluate(facts: AppFacts, lang: String): List<FiredRule> {
        val baseRules = rules.rules.filter { it.requiresAnyRule.isEmpty() }
        val dependentRules = rules.rules.filter { it.requiresAnyRule.isNotEmpty() }
        val fired = mutableListOf<ScamRule>()
        for (rule in baseRules) if (rule.conditions.all { holds(it, facts) }) fired += rule
        val firedIds = fired.map { it.id }.toSet()
        for (rule in dependentRules) {
            if (rule.requiresAnyRule.any { it in firedIds } && rule.conditions.all { holds(it, facts) }) fired += rule
        }
        return fired.map { r ->
            FiredRule(
                ruleId = r.id,
                severity = parseSeverity(r.severity),
                harm = r.harm,
                explanation = r.explanation.get(lang),
                evidence = fill(r.evidence.get(lang), r, facts),
            )
        }
    }

    private fun holds(c: RuleCondition, f: AppFacts): Boolean {
        return when (c.fact) {
            "sideloaded" -> c.equals == f.sideloaded
            "fromStore" -> c.equals == f.fromStore
            "system" -> c.equals == f.isSystem
            "notificationListener" -> c.equals == f.declaresNotificationListener
            "accessibilityService" -> c.equals == f.declaresAccessibilityService
            "deviceAdmin" -> c.equals == f.declaresDeviceAdmin
            "debuggable" -> c.equals == f.debuggable
            "hiddenLauncher" -> c.equals == !f.hasLauncherIcon
            "iconHiddenAfterInstall" -> c.equals == f.iconHiddenAfterInstall
            "brandLabelMatch" -> c.equals == (f.brandMatch != null)
            "officialBrandPackage" -> c.equals == (f.brandMatch?.isOfficialPackage == true)
            "genericLureLabel" -> c.equals == f.genericLureLabel
            "permissions" -> c.anyOf?.any { it in f.requestedPermissions } ?: false
            "grantedPermissions" -> c.anyOf?.any { it in f.grantedPermissions } ?: false
            "installSource" -> c.anyOf?.contains(f.installSource) ?: false
            "targetSdk" -> compare(f.targetSdk, c)
            "installedDaysAgo" -> compare(f.installedDaysAgo, c)
            else -> false
        }
    }

    private fun compare(v: Int, c: RuleCondition): Boolean {
        c.lessThan?.let { if (v >= it) return false }
        c.greaterThan?.let { if (v <= it) return false }
        return c.lessThan != null || c.greaterThan != null
    }

    private fun fill(template: String, rule: ScamRule, f: AppFacts): String {
        val matched = rule.conditions.firstOrNull { it.fact == "permissions" || it.fact == "grantedPermissions" }
            ?.anyOf?.filter { it in f.requestedPermissions }?.joinToString(", ") { it.substringAfterLast('.') } ?: ""
        return template
            .replace("{installer}", installerName(f))
            .replace("{matched}", matched)
            .replace("{label}", f.label)
            .replace("{brand}", f.brandMatch?.brandName ?: "")
            .replace("{targetSdk}", f.targetSdk.toString())
            .replace("{installedDaysAgo}", f.installedDaysAgo.toString())
    }

    private fun installerName(f: AppFacts): String = f.installerPackage ?: f.installSource.lowercase().replace('_', ' ')

    companion object {
        fun parseSeverity(s: String): Severity = runCatching { Severity.valueOf(s.uppercase()) }.getOrDefault(Severity.LOW)

        fun verdictFor(fired: List<FiredRule>): TriageVerdict = when (fired.maxOfOrNull { it.severity }) {
            Severity.CRITICAL -> TriageVerdict.LIKELY_HARMFUL
            Severity.HIGH -> TriageVerdict.SUSPICIOUS
            Severity.LOW, Severity.INFO -> TriageVerdict.REVIEW
            null -> TriageVerdict.NONE
        }
    }
}

/** Default v1.0 triage model: the explainable rule engine. */
@Singleton
class RuleBasedTriageModel @Inject constructor(private val loader: BundledDatabaseLoader) : TriageModel {
    override val modelId: String = "rules"
    override val modelVersion: String get() = "scam_rules " + (cachedVersion ?: "")
    private var cachedVersion: String? = null

    override suspend fun triage(facts: AppFacts, lang: String): TriageResult {
        val db = loader.get()
        cachedVersion = db.manifest.files.firstOrNull { it.kind == "scam_rules" }?.version ?: db.manifest.version
        val fired = ScamRuleEngine(db.scamRules).evaluate(facts, lang)
        return TriageResult(ScamRuleEngine.verdictFor(fired), fired, confidence = 1.0f, modelId = modelId)
    }
}
