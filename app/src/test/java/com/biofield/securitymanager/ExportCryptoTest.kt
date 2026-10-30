package com.biofield.securitymanager

import com.biofield.securitymanager.data.export.ExportCrypto
import com.biofield.securitymanager.data.export.ExportDecryptException
import com.biofield.securitymanager.data.export.ExportFormat
import com.biofield.securitymanager.data.export.ExportParseException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ExportCryptoTest {
    private val plain = """{"app":"PhoneGuard","appVersion":"1.2.0","scanRuns":[]}""".toByteArray()
    private val pass = "correct horse battery".toCharArray()

    @Test fun `round trip`() {
        val ct = ExportCrypto.encrypt(plain, pass.copyOf())
        assertTrue(ExportCrypto.isEncrypted(ct))
        assertFalse(ExportCrypto.isEncrypted(plain))
        assertArrayEquals(plain, ExportCrypto.decrypt(ct, pass.copyOf()))
        // Header fields are what we claim: version 1, PBKDF2-HMAC-SHA256, >= 310k iterations, 16-byte salt, 12-byte IV.
        assertEquals(1, ct[5].toInt())
        assertEquals(1, ct[6].toInt())
        val iterations = java.nio.ByteBuffer.wrap(ct, 7, 4).int
        assertTrue(iterations >= 310_000)
        assertEquals(ExportCrypto.SALT_BYTES, ct[11].toInt())
        assertEquals(ExportCrypto.IV_BYTES, ct[12 + ExportCrypto.SALT_BYTES].toInt())
    }

    @Test fun `salt and iv are random so the same input never encrypts the same way`() {
        val a = ExportCrypto.encrypt(plain, pass.copyOf())
        val b = ExportCrypto.encrypt(plain, pass.copyOf())
        assertFalse(a.contentEquals(b))
        assertNotEquals(a.copyOfRange(12, 28).toList(), b.copyOfRange(12, 28).toList())
    }

    @Test fun `wrong passphrase fails cleanly`() {
        val ct = ExportCrypto.encrypt(plain, pass.copyOf())
        val e = assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(ct, "wrong".toCharArray()) }
        assertTrue(e.message!!.contains("passphrase"))
    }

    @Test fun `tampered ciphertext, tag and header all fail`() {
        val ct = ExportCrypto.encrypt(plain, pass.copyOf())
        val body = ct.copyOf().also { it[it.size - 20] = (it[it.size - 20].toInt() xor 0x01).toByte() }
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(body, pass.copyOf()) }
        val tag = ct.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x80).toByte() }
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(tag, pass.copyOf()) }
        val salt = ct.copyOf().also { it[13] = (it[13].toInt() xor 0x01).toByte() }
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(salt, pass.copyOf()) }
        val truncated = ct.copyOfRange(0, 20)
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(truncated, pass.copyOf()) }
        val unknownVersion = ct.copyOf().also { it[5] = 9 }
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(unknownVersion, pass.copyOf()) }
        assertThrows(ExportDecryptException::class.java) { ExportCrypto.decrypt(plain, pass.copyOf()) }
    }

    @Test fun `empty passphrase and weak iteration counts are rejected`() {
        assertThrows(IllegalArgumentException::class.java) { ExportCrypto.encrypt(plain, CharArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { ExportCrypto.encrypt(plain, pass.copyOf(), iterations = 1000) }
    }

    @Test fun `export format parses history tables and rejects foreign files`() {
        val text = """
            {"app":"PhoneGuard","appVersion":"1.1.0","exportedAt":1700000000000,"threatDatabaseVersion":"2026.10.1",
             "scanRuns":[{"id":1,"startedAt":1,"finishedAt":2,"trigger":"MANUAL","status":"DONE","appsScanned":10,"dbVersion":"x","pass":3,"attention":1,"unavailable":0,"critical":0,"newFindings":1,"resolvedFindings":0},{"bogus":true}],
             "changeEvents":[{"kind":"APP_INSTALLED","packageName":"a.b","title":"AB","detail":null,"at":5}],
             "permissionEvents":[{"packageName":"a.b","permission":"android.permission.CAMERA","event":"GRANTED","at":6}],
             "smishingChecks":[{"textHash":"ab","verdict":"SUSPICIOUS","score":5,"source":"PASTE","at":7}],
             "apps":[{"packageName":"ignored"}]}
        """.trimIndent()
        val p = ExportFormat.parse(text)
        assertEquals("1.1.0", p.appVersion)
        assertEquals(1, p.scanRuns.size)
        assertEquals(1, p.changeEvents.size)
        assertEquals(null, p.changeEvents[0].detail)
        assertEquals(1, p.permissionEvents.size)
        assertEquals(1, p.smishingChecks.size)
        assertFalse(p.isEmpty)
        assertTrue(ExportFormat.parse("""{"app":"PhoneGuard"}""").isEmpty)
        assertThrows(ExportParseException::class.java) { ExportFormat.parse("""{"app":"Other"}""") }
        assertThrows(ExportParseException::class.java) { ExportFormat.parse("not json") }
        assertThrows(ExportParseException::class.java) { ExportFormat.parse("[1,2]") }
    }

    @Test fun `encrypted export decrypts back to a parseable export`() {
        val text = """{"app":"PhoneGuard","appVersion":"1.2.0","exportedAt":1,"changeEvents":[{"kind":"FINDING_NEW","title":"T","at":1}]}"""
        val ct = ExportCrypto.encrypt(text.toByteArray(), pass.copyOf())
        val back = ExportFormat.parse(ExportCrypto.decrypt(ct, pass.copyOf()).toString(Charsets.UTF_8))
        assertEquals(1, back.changeEvents.size)
    }
}
