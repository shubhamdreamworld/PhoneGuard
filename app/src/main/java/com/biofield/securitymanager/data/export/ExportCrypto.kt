package com.biofield.securitymanager.data.export

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Thrown when a container cannot be opened: wrong passphrase, tampering, truncation or an unknown version. */
class ExportDecryptException(message: String, cause: Throwable? = null) : GeneralSecurityException(message, cause)

/**
 * Passphrase-encrypted container around the JSON export.
 *
 * Layout (all integers big-endian):
 * ```
 * magic  "PGENC"      5 bytes
 * version            1 byte  (1)
 * kdf                1 byte  (1 = PBKDF2-HMAC-SHA256)
 * iterations         4 bytes
 * saltLen            1 byte, salt
 * ivLen              1 byte, iv (12 bytes for GCM)
 * ciphertext || tag  AES-256-GCM, 128-bit tag, header bytes as additional authenticated data
 * ```
 * Pure JCA: available on API 26+ and on the JVM, so it is unit-tested without Android.
 */
object ExportCrypto {
    val MAGIC: ByteArray = "PGENC".toByteArray(Charsets.US_ASCII)
    const val VERSION: Int = 1
    const val KDF_PBKDF2_HMAC_SHA256: Int = 1
    /** OWASP 2023 guidance for PBKDF2-HMAC-SHA256 is 600k; 310k is the floor requested for this app. */
    const val DEFAULT_ITERATIONS: Int = 310_000
    const val MIN_ITERATIONS: Int = 310_000
    const val MAX_ITERATIONS: Int = 5_000_000
    const val SALT_BYTES: Int = 16
    const val IV_BYTES: Int = 12
    private const val TAG_BITS = 128
    private const val KEY_BITS = 256

    fun isEncrypted(bytes: ByteArray): Boolean = bytes.size > MAGIC.size && bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)

    fun encrypt(plain: ByteArray, passphrase: CharArray, iterations: Int = DEFAULT_ITERATIONS, random: SecureRandom = SecureRandom()): ByteArray {
        require(passphrase.isNotEmpty()) { "empty passphrase" }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) { "iterations out of range" }
        val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
        val iv = ByteArray(IV_BYTES).also(random::nextBytes)
        val header = header(iterations, salt, iv)
        val key = deriveKey(passphrase, salt, iterations)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(header)
        val ct = cipher.doFinal(plain)
        key.fill(0)
        return ByteArrayOutputStream(header.size + ct.size).apply { write(header); write(ct) }.toByteArray()
    }

    /** @throws ExportDecryptException on a wrong passphrase, tampered or truncated container, or unknown version/kdf. */
    fun decrypt(container: ByteArray, passphrase: CharArray): ByteArray {
        if (!isEncrypted(container)) throw ExportDecryptException("not an encrypted PhoneGuard export")
        val buf = ByteBuffer.wrap(container)
        buf.position(MAGIC.size)
        try {
            val version = buf.get().toInt() and 0xFF
            if (version != VERSION) throw ExportDecryptException("unsupported container version $version")
            val kdf = buf.get().toInt() and 0xFF
            if (kdf != KDF_PBKDF2_HMAC_SHA256) throw ExportDecryptException("unsupported kdf $kdf")
            val iterations = buf.int
            if (iterations !in 1..MAX_ITERATIONS) throw ExportDecryptException("bad iteration count")
            val saltLen = buf.get().toInt() and 0xFF
            val salt = ByteArray(saltLen).also(buf::get)
            val ivLen = buf.get().toInt() and 0xFF
            val iv = ByteArray(ivLen).also(buf::get)
            if (saltLen < 8 || ivLen != IV_BYTES) throw ExportDecryptException("bad salt/iv length")
            val headerLen = buf.position()
            val header = container.copyOfRange(0, headerLen)
            val ct = container.copyOfRange(headerLen, container.size)
            if (ct.size < TAG_BITS / 8) throw ExportDecryptException("truncated")
            val key = deriveKey(passphrase, salt, iterations)
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
                cipher.updateAAD(header)
                return cipher.doFinal(ct)
            } finally {
                key.fill(0)
            }
        } catch (e: ExportDecryptException) {
            throw e
        } catch (e: GeneralSecurityException) {
            // AEADBadTagException covers both a wrong passphrase and any modified byte; they are indistinguishable by design.
            throw ExportDecryptException("wrong passphrase or damaged file", e)
        } catch (e: RuntimeException) {
            // BufferUnderflowException and friends from a truncated header.
            throw ExportDecryptException("damaged file", e)
        }
    }

    internal fun header(iterations: Int, salt: ByteArray, iv: ByteArray): ByteArray =
        ByteBuffer.allocate(MAGIC.size + 1 + 1 + 4 + 1 + salt.size + 1 + iv.size)
            .put(MAGIC).put(VERSION.toByte()).put(KDF_PBKDF2_HMAC_SHA256.toByte()).putInt(iterations)
            .put(salt.size.toByte()).put(salt).put(iv.size.toByte()).put(iv)
            .array()

    private fun deriveKey(passphrase: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passphrase, salt, iterations, KEY_BITS)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
