package com.biofield.securitymanager.engine.smishing

import com.biofield.securitymanager.data.assets.BrandDb
import com.biofield.securitymanager.data.assets.LexiconDb
import com.biofield.securitymanager.data.assets.UrlHeuristicsDb
import kotlinx.serialization.Serializable

enum class SmishingVerdict { LIKELY_SCAM, SUSPICIOUS, NO_RED_FLAGS }

@Serializable
data class SmishingReason(
    /** "url:<cueKey>" or "lex:<category>" */
    val key: String,
    val weight: Int,
    val detail: String,
)

data class SmishingResult(
    val verdict: SmishingVerdict,
    val score: Int,
    val reasons: List<SmishingReason>,
    val urls: List<String>,
)

/**
 * Combines URL heuristics and lexicon scoring into a verdict. Thresholds come from url_heuristics.json.
 * Deterministic and fully on-device.
 */
class SmishingAnalyzer(
    private val lexicon: LexiconDb,
    private val urlCfg: UrlHeuristicsDb,
    brands: BrandDb,
) {
    private val urlHeuristics = UrlHeuristics(urlCfg, brands)
    private val lexiconMatcher = LexiconMatcher(lexicon)

    fun analyze(text: String): SmishingResult {
        val reasons = mutableListOf<SmishingReason>()
        val urls = UrlExtractor.extract(text)
        var score = 0

        var urlPresenceCounted = false
        for (u in urls) {
            for (cue in urlHeuristics.analyze(u)) {
                if (cue.key == "hasUrl") {
                    if (urlPresenceCounted) continue
                    urlPresenceCounted = true
                }
                score += cue.weight
                reasons += SmishingReason("url:${cue.key}", cue.weight, cue.detail)
            }
        }

        val hits = lexiconMatcher.match(text)
        val byCategory = hits.groupBy { it.category }
        for ((cat, l) in byCategory) {
            val w = l.sumOf { it.weight }
            score += w
            reasons += SmishingReason("lex:$cat", w, l.joinToString(", ") { it.term })
        }
        // Combination bonus: an OTP/credential request together with urgency or blocking is the classic pattern.
        if ("otp" in byCategory && ("urgency" in byCategory || "block" in byCategory)) {
            score += 3
            reasons += SmishingReason("combo:otp_pressure", 3, "")
        }
        if (urls.isNotEmpty() && ("kyc" in byCategory || "block" in byCategory || "prize" in byCategory || "govt" in byCategory)) {
            score += 2
            reasons += SmishingReason("combo:link_lure", 2, "")
        }
        val penalty = lexiconMatcher.safeHintPenalty(text)
        if (penalty > 0) {
            score -= penalty
            reasons += SmishingReason("safe:do_not_share", -penalty, "")
        }
        score = score.coerceAtLeast(0)
        val verdict = when {
            score >= urlCfg.thresholds.likelyScam -> SmishingVerdict.LIKELY_SCAM
            score >= urlCfg.thresholds.suspicious -> SmishingVerdict.SUSPICIOUS
            else -> SmishingVerdict.NO_RED_FLAGS
        }
        return SmishingResult(verdict, score, reasons.sortedByDescending { it.weight }, urls)
    }
}
