package com.biofield.securitymanager.engine.signatures

import com.biofield.securitymanager.data.assets.SignatureDb
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import kotlin.coroutines.coroutineContext

object ApkHasher {
    /** Chunked SHA-256 of a file; cooperative cancellation between chunks. */
    suspend fun sha256(path: String, chunk: Int = 64 * 1024): String? {
        val f = File(path)
        if (!f.isFile || !f.canRead()) return null
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(chunk)
        FileInputStream(f).use { input ->
            while (true) {
                coroutineContext.ensureActive()
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

data class SignatureMatch(val family: String, val severity: String, val source: String, val kind: String)

class SignatureMatcher(private val db: SignatureDb) {
    private val hashIndex = db.hashes.associateBy { it.sha256.lowercase() }
    private val pairIndex = db.packageCertPairs.groupBy { it.packageName }

    val isEmpty: Boolean get() = db.entryCount == 0

    fun matchHash(sha256: String?): SignatureMatch? =
        sha256?.let { hashIndex[it.lowercase()] }?.let { SignatureMatch(it.family, it.severity, it.source, "apk-hash") }

    fun matchPackageCert(packageName: String, certs: Collection<String>): SignatureMatch? {
        val candidates = pairIndex[packageName] ?: return null
        val lower = certs.map { it.lowercase().replace(":", "") }.toSet()
        return candidates.firstOrNull { it.certSha256.lowercase().replace(":", "") in lower }
            ?.let { SignatureMatch(it.family, it.severity, it.source, "package-cert") }
    }
}
