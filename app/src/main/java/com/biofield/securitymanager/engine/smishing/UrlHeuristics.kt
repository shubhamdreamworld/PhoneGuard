package com.biofield.securitymanager.engine.smishing

import com.biofield.securitymanager.data.assets.BrandDb
import com.biofield.securitymanager.data.assets.UrlHeuristicsDb
import java.util.Locale

/** One triggered cue with its weight and an i18n key (resolved to text by the UI). */
data class Cue(val key: String, val weight: Int, val detail: String)

/** Pure URL heuristics. No network; everything is string analysis against bundled lists. */
class UrlHeuristics(private val cfg: UrlHeuristicsDb, private val brands: BrandDb) {

    private val ipv4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun analyze(raw: String): List<Cue> {
        val url = UrlExtractor.parse(raw) ?: return emptyList()
        val cues = mutableListOf<Cue>()
        fun w(k: String) = cfg.weights[k] ?: 0
        val host = url.hostAscii
        cues += Cue("hasUrl", w("hasUrl"), host)

        if (ipv4.matches(host) || host.startsWith("[")) cues += Cue("ipLiteralHost", w("ipLiteralHost"), host)
        if (host.split('.').any { it.startsWith("xn--") }) cues += Cue("punycodeHost", w("punycodeHost"), host)
        if (url.hasUserInfo) cues += Cue("atSignInUrl", w("atSignInUrl"), raw)
        if (url.port != -1 && url.port != 80 && url.port != 443) cues += Cue("nonStandardPort", w("nonStandardPort"), url.port.toString())
        if (url.scheme == "http" && raw.startsWith("http://", ignoreCase = true)) cues += Cue("httpNotHttps", w("httpNotHttps"), host)
        if (raw.length >= cfg.longUrlLength) cues += Cue("longUrl", w("longUrl"), "${raw.length} chars")
        if (url.path.lowercase(Locale.ROOT).endsWith(".apk") || raw.lowercase(Locale.ROOT).contains(".apk")) {
            cues += Cue("apkLink", w("apkLink"), raw)
        }

        val registrable = registrableDomain(host)
        val labels = host.split('.')
        if (labels.size - registrable.split('.').size >= cfg.manySubdomainsThreshold) {
            cues += Cue("manySubdomains", w("manySubdomains"), host)
        }
        if (registrable in cfg.shorteners || host in cfg.shorteners) cues += Cue("shortener", w("shortener"), registrable)

        val tld = publicSuffix(host)
        val isSafeTld = cfg.safeTlds.any { host == it || host.endsWith(".$it") }
        if (!isSafeTld && tld in cfg.suspiciousTlds) cues += Cue("suspiciousTld", w("suspiciousTld"), ".$tld")

        // Brand look-alike on the registrable domain's second-level label. Government suffixes (gov.in, nic.in, ...)
        // are allocated by NIC, so a brand word there (incometaxindiaefiling.gov.in) is official by construction.
        val sld = registrable.substringBefore('.')
        val officialDomains = brands.brands.flatMap { b -> b.domains.map { it.lowercase(Locale.ROOT) to b } }
        val isOfficial = isSafeTld || officialDomains.any { (d, _) -> host == d || host.endsWith(".$d") }
        if (!isOfficial) {
            var lookalike: Pair<String, String>? = null
            for ((d, b) in officialDomains) {
                val officialSld = registrableDomain(d).substringBefore('.')
                if (officialSld.length >= cfg.minLookalikeLength && sld.length >= cfg.minLookalikeLength) {
                    val dist = Levenshtein.distance(sld, officialSld)
                    if (dist in 1..maxLookalikeDistance(officialSld)) { lookalike = sld to b.name; break }
                }
            }
            if (lookalike != null) {
                cues += Cue("brandLookalike", w("brandLookalike"), "${lookalike.first} ~ ${lookalike.second}")
            } else {
                // Brand keyword embedded in a non-official host (e.g. sbi-kyc-update.xyz, hdfcbank.secure-login.top).
                // Short keywords (3-4 chars) must match a whole host label; longer ones may be embedded.
                val tokens = host.split('.', '-', '_').filter { it.isNotBlank() }
                val hostCompact = tokens.joinToString("")
                fun keywordInHost(kw: String): Boolean {
                    val k = kw.lowercase(Locale.ROOT).replace(" ", "")
                    if (k.length < 3) return false
                    if (tokens.any { it == k }) return true
                    return k.length >= 5 && hostCompact.contains(k)
                }
                val brand = brands.brands.firstOrNull { b -> b.keywords.any { keywordInHost(it) } }
                if (brand != null) cues += Cue("brandInHostNotOfficial", w("brandInHostNotOfficial"), "${brand.name} in $host")
            }
        }
        return cues.filter { it.weight > 0 || it.key == "hasUrl" }
    }

    /**
     * Edit-distance budget for a look-alike. Two edits on a 5-7 letter brand label match unrelated English words
     * (kotak~total, google~doodle, umang~among, fedex~index), so short labels only get one edit; the configured
     * maximum applies from eight letters (hdfcbank, onlinesbi, icicibank, ...).
     */
    fun maxLookalikeDistance(officialSld: String): Int =
        if (officialSld.length <= SHORT_LABEL_MAX) minOf(1, cfg.maxLookalikeDistance) else cfg.maxLookalikeDistance

    /** Public suffix approximation using the bundled multi-part TLD list. */
    fun publicSuffix(host: String): String {
        val multi = cfg.multiPartTlds.firstOrNull { host.endsWith(".$it") }
        return multi ?: host.substringAfterLast('.')
    }

    /** e.g. "a.b.onlinesbi.sbi" -> "onlinesbi.sbi"; "x.y.gov.in" -> "y.gov.in" */
    fun registrableDomain(host: String): String {
        val suffix = publicSuffix(host)
        if (host == suffix) return host
        val prefix = host.removeSuffix(".$suffix")
        val sld = prefix.substringAfterLast('.')
        return "$sld.$suffix"
    }

    private companion object {
        const val SHORT_LABEL_MAX = 7
    }
}

object Levenshtein {
    fun distance(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length
        var prev = IntArray(b.length + 1) { it }
        var cur = IntArray(b.length + 1)
        for (i in 1..a.length) {
            cur[0] = i
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                cur[j] = minOf(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            }
            val t = prev; prev = cur; cur = t
        }
        return prev[b.length]
    }
}
