package com.biofield.securitymanager.engine.rules

import com.biofield.securitymanager.data.assets.BrandDb
import java.text.Normalizer
import java.util.Locale

/** Matches app labels against the Indian brand list and generic lure keywords. Pure Kotlin. */
class BrandLookalikeDetector(private val brands: BrandDb) {

    fun matchLabel(label: String, packageName: String): BrandMatch? {
        val norm = normalize(label)
        if (norm.isBlank()) return null
        for (brand in brands.brands) {
            if (packageName in brand.officialPackages) {
                return BrandMatch(brand.id, brand.name, brand.keywords.firstOrNull() ?: brand.name, isOfficialPackage = true)
            }
        }
        for (brand in brands.brands) {
            for (kw in brand.keywords) {
                val k = normalize(kw)
                if (k.length < 3) continue
                if (containsWord(norm, k)) return BrandMatch(brand.id, brand.name, kw, isOfficialPackage = false)
            }
        }
        return null
    }

    fun isGenericLure(label: String): Boolean {
        val norm = normalize(label)
        return brands.genericKeywords.keywords.any { containsWord(norm, normalize(it)) }
    }

    /** Returns true if `packageName` is a known official package of any brand. */
    fun isOfficialPackage(packageName: String): Boolean = brands.brands.any { packageName in it.officialPackages }

    companion object {
        fun normalize(s: String): String {
            val stripped = Normalizer.normalize(s, Normalizer.Form.NFKD).replace(Regex("\\p{M}+"), "")
            return stripped.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9\\u0900-\\u097F]+"), " ").trim()
        }

        /** Word-boundary containment on space-normalised strings; multi-word needles are matched as phrases. */
        fun containsWord(haystack: String, needle: String): Boolean {
            if (needle.isBlank()) return false
            val h = " $haystack "
            val n = " $needle "
            return h.contains(n)
        }
    }
}
