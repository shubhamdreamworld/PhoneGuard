package com.biofield.securitymanager.engine.inventory

import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.os.Build
import java.security.MessageDigest

object CertificateExtractor {
    fun sha256List(info: PackageInfo): List<String> = signatures(info).map { sha256Hex(it.toByteArray()) }

    /** SHA-1 fingerprints, the form most public stalkerware indicator lists publish. Used only for matching. */
    fun sha1List(info: PackageInfo): List<String> = signatures(info).map { sha1Hex(it.toByteArray()) }

    private fun signatures(info: PackageInfo): List<Signature> {
        val sigs: Array<Signature>? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val si = info.signingInfo
            if (si == null) null else if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION")
            info.signatures
        }
        return sigs.orEmpty().toList()
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun sha1Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-1").digest(bytes).joinToString("") { "%02x".format(it) }
}
