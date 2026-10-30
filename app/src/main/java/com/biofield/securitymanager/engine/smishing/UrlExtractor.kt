package com.biofield.securitymanager.engine.smishing

import java.net.IDN
import java.net.URI
import java.util.Locale

/** Parsed view of a URL found in a message. */
data class ParsedUrl(
    val raw: String,
    val scheme: String,
    val host: String,
    val port: Int,
    val path: String,
    val hasUserInfo: Boolean,
) {
    val hostAscii: String get() = runCatching { IDN.toASCII(host) }.getOrDefault(host).lowercase(Locale.ROOT)
}

object UrlExtractor {
    // Matches http(s) URLs and bare domains with a path or a known-looking TLD.
    // Bare-domain labels are limited to Latin/Greek/Cyrillic letters, digits and '-': Devanagari words followed by a
    // full stop ("जाएगा.update") are sentence text, not hosts, and would otherwise register as punycode hosts.
    private val urlRegex = Regex(
        """(?i)\b((?:https?://|www\.)[^\s<>"'ऀ-ॿ]+|(?:[a-z0-9À-ɏͰ-ϿЀ-ӿ-]+\.)+[a-z]{2,24}(?:/[^\s<>"'ऀ-ॿ]*)?)""",
    )
    private val trailing = Regex("""[.,;:!?)\]}'"]+$""")

    /**
     * TLDs accepted for a bare domain without a path. Indian SMS routinely omit the space after a full stop
     * ("due.Visit branch", "Rs.500.Avl Bal"), so a bare "word.word" is only a URL when the last label is a real TLD
     * written in lowercase, or when a path follows. Scheme / www URLs are always accepted.
     */
    private val knownTlds = setOf(
        "com", "in", "net", "org", "co", "io", "me", "ly", "gl", "to", "cc", "tv", "info", "biz", "app", "dev", "xyz",
        "top", "online", "site", "link", "click", "live", "shop", "store", "club", "vip", "icu", "buzz", "cfd", "sbs",
        "cyou", "rest", "quest", "monster", "fun", "space", "website", "work", "tk", "ml", "ga", "cf", "gq", "pw", "ws",
        "su", "ru", "cn", "us", "uk", "au", "sg", "br", "nz", "de", "fr", "eu", "asia", "mobi", "name", "pro", "best",
        "sbi", "gov", "nic", "ac", "edu", "mil", "int", "page", "id", "at", "be", "ch", "cz", "es", "gd", "gy", "ae",
        "lol", "cam", "zip", "mov", "ee", "is", "it", "nl", "no", "pl", "se", "vn", "ph", "pk", "lk", "np", "bd", "my",
        "th", "tw", "hk", "jp", "kr", "ca", "mx", "ar", "za", "ng", "ke", "sh", "st", "ai", "bond", "lat", "icu",
    )

    fun extract(text: String): List<String> = urlRegex.findAll(text)
        .map { it.value.replace(trailing, "") }
        .filter { looksLikeUrl(it) }
        .distinct()
        .toList()

    private fun looksLikeUrl(s: String): Boolean {
        if (s.startsWith("http", ignoreCase = true) || s.startsWith("www.", ignoreCase = true)) return true
        // Bare domains: require a dot and a plausible TLD, exclude things like "e.g" or decimals.
        val host = s.substringBefore('/')
        val tld = host.substringAfterLast('.')
        if (tld.length < 2 || tld.any { it.isDigit() }) return false
        // "due.Visit", "Rs.500.Avl": a sentence continued after a full stop, not a host.
        if (tld.any { it.isUpperCase() }) return false
        // avoid matching file names like "report.pdf" / "image.jpg"
        val fileExts = setOf("pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "txt", "mp4", "mp3", "zip")
        if (tld.lowercase(Locale.ROOT) in fileExts && !s.contains('/')) return false
        if (!s.contains('/') && tld.lowercase(Locale.ROOT) !in knownTlds) return false
        return host.count { it == '.' } >= 1
    }

    fun parse(raw: String): ParsedUrl? {
        val withScheme = if (raw.contains("://")) raw else "http://$raw"
        return try {
            val uri = URI(withScheme)
            val host = uri.host ?: run {
                // java.net.URI rejects some hosts (underscores, IDN); fall back to a manual split.
                val afterScheme = withScheme.substringAfter("://")
                afterScheme.substringBefore('/').substringAfter('@').substringBefore(':').ifBlank { return null }
            }
            ParsedUrl(
                raw = raw,
                scheme = (uri.scheme ?: "http").lowercase(Locale.ROOT),
                host = host.lowercase(Locale.ROOT).trimEnd('.'),
                port = uri.port,
                path = uri.rawPath ?: "",
                hasUserInfo = uri.rawUserInfo != null || withScheme.substringAfter("://").substringBefore('/').contains('@'),
            )
        } catch (_: Exception) {
            null
        }
    }
}
