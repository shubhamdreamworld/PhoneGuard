package com.biofield.securitymanager.engine.smishing

import com.biofield.securitymanager.data.assets.LexiconDb
import java.text.Normalizer
import java.util.Locale

data class LexiconHit(val term: String, val weight: Int, val category: String)

/** Scores a message against the bundled EN / Hinglish / Hindi lexicon. Pure Kotlin. */
class LexiconMatcher(private val lexicon: LexiconDb) {

    fun match(text: String): List<LexiconHit> {
        val norm = normalize(text)
        if (norm.isBlank()) return emptyList()
        val hits = mutableListOf<LexiconHit>()
        val padded = " $norm "
        for (term in lexicon.terms) {
            val t = normalize(term.t)
            if (t.isBlank()) continue
            if (padded.contains(" $t ")) hits += LexiconHit(term.t, term.w, term.cat)
        }
        // Only count the strongest hit per category twice at most, to avoid a long message inflating the score.
        return hits.groupBy { it.category }.flatMap { (_, l) -> l.sortedByDescending { it.weight }.take(2) }
    }

    fun safeHintPenalty(text: String): Int {
        val padded = " ${normalize(text)} "
        return lexicon.safeHints.terms.filter { padded.contains(" ${normalize(it.t)} ") }.sumOf { it.w }
    }

    companion object {
        fun normalize(s: String): String {
            val nfkc = Normalizer.normalize(s, Normalizer.Form.NFKC).lowercase(Locale.ROOT)
            // Keep Latin letters, digits, Devanagari block, and collapse everything else to single spaces.
            return nfkc.replace(Regex("[^a-z0-9\\u0900-\\u097F-]+"), " ").replace(Regex("\\s+"), " ").trim()
        }
    }
}
