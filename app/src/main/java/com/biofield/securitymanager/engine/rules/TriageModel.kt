package com.biofield.securitymanager.engine.rules

import com.biofield.securitymanager.model.Severity

enum class TriageVerdict { NONE, REVIEW, SUSPICIOUS, LIKELY_HARMFUL }

data class FiredRule(
    val ruleId: String,
    val severity: Severity,
    val harm: String,
    /** Localised explanation ("why it matters"). */
    val explanation: String,
    /** Localised, template-filled evidence line. */
    val evidence: String,
)

data class TriageResult(
    val verdict: TriageVerdict,
    val fired: List<FiredRule>,
    /** 0..1. Rule engines report 1.0 for deterministic rules; an ML model would report its calibrated score. */
    val confidence: Float,
    val modelId: String,
) {
    val maxSeverity: Severity? get() = fired.maxOfOrNull { it.severity }
}

/**
 * Triage model slot. v1.0 binds [RuleBasedTriageModel]. A future LiteRT model (static-feature INT8 MLP with a
 * rejection band, see ROADMAP 7.3) implements this same interface and is swapped in via Hilt without UI changes.
 * A rejected ("needs review") ML outcome maps to [TriageVerdict.REVIEW] with its confidence.
 */
interface TriageModel {
    val modelId: String
    val modelVersion: String
    suspend fun triage(facts: AppFacts, lang: String): TriageResult
}
