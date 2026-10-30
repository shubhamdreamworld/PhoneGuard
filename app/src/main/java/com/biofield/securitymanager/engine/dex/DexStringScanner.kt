package com.biofield.securitymanager.engine.dex

import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.InputStream
import java.util.zip.ZipFile
import kotlin.coroutines.coroutineContext

/**
 * Streams every `classes*.dex` entry of an APK and reports which byte patterns occur.
 * Class prefixes are matched in dex descriptor form ("Lcom/example/sdk"), which is how the dex type/string
 * tables encode class names, so no dex parsing is needed and nothing but a 256 KB chunk is in memory.
 */
class DexStringScanner(patterns: Map<String, String>) {

    /** patternId -> descriptor bytes */
    private val trie = ByteTrie()
    private val maxLen: Int

    init {
        var m = 1
        for ((id, prefix) in patterns) {
            val descriptor = "L" + prefix.trimEnd('.').replace('.', '/')
            val bytes = descriptor.toByteArray(Charsets.US_ASCII)
            trie.insert(bytes, id)
            if (bytes.size > m) m = bytes.size
        }
        maxLen = m
    }

    /** Returns matched pattern ids -> the descriptor that matched. */
    suspend fun scanApk(apkPath: String, chunkSize: Int = 256 * 1024): Map<String, String> =
        scanApks(listOf(apkPath), chunkSize)

    /**
     * Scans the base APK and every split APK of one app (`ApplicationInfo.splitSourceDirs`); feature splits can
     * carry their own `classes*.dex`. Unreadable paths are skipped, never thrown.
     */
    suspend fun scanApks(apkPaths: List<String>, chunkSize: Int = 256 * 1024): Map<String, String> {
        val found = HashMap<String, String>()
        for (apkPath in apkPaths) {
            coroutineContext.ensureActive()
            val file = File(apkPath)
            if (!file.isFile || !file.canRead()) continue
            try {
                ZipFile(file).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        coroutineContext.ensureActive()
                        val e = entries.nextElement()
                        val name = e.name
                        if (!(name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/'))) continue
                        zip.getInputStream(e).use { scanStream(it, found, chunkSize) }
                    }
                }
            } catch (e: java.io.IOException) {
                // Corrupt or vanished APK (e.g. uninstalled mid-scan): report what was found so far.
            }
        }
        return found
    }

    suspend fun scanStream(input: InputStream, found: MutableMap<String, String>, chunkSize: Int) {
        // Keep `maxLen` bytes of overlap. A pattern (<= maxLen bytes) that starts before `len - maxLen` has its
        // following boundary byte inside the buffer, so it can be decided now; later start positions are carried
        // over and re-scanned together with the next chunk. Only at end-of-stream is "no next byte" a boundary.
        val overlap = maxLen
        val buf = ByteArray(chunkSize + overlap)
        var carry = 0
        while (true) {
            coroutineContext.ensureActive()
            val read = input.read(buf, carry, chunkSize)
            if (read <= 0) {
                scanBuffer(buf, 0, carry, carry, found)
                break
            }
            val len = carry + read
            val decided = if (len > overlap) len - overlap else 0
            scanBuffer(buf, 0, decided, len, found)
            carry = len - decided
            System.arraycopy(buf, decided, buf, 0, carry)
        }
    }

    /** Scans start positions in [from, until); the trie may read ahead up to `len`. */
    private fun scanBuffer(buf: ByteArray, from: Int, until: Int, len: Int, found: MutableMap<String, String>) {
        var i = from
        while (i < until) {
            if (buf[i] == L_BYTE && i + 1 < len && buf[i + 1] in LOWER_A..LOWER_Z) {
                trie.matchAt(buf, i, len)?.let { (id, desc) -> if (id !in found) found[id] = desc }
            }
            i++
        }
    }

    private companion object {
        const val L_BYTE = 'L'.code.toByte()
        const val LOWER_A = 'a'.code.toByte()
        const val LOWER_Z = 'z'.code.toByte()
    }
}

/** Minimal byte trie for multi-pattern prefix matching. */
class ByteTrie {
    private class Node {
        val children = HashMap<Byte, Node>(4)
        var terminalId: String? = null
        var terminalDesc: String? = null
    }

    private val root = Node()

    fun insert(bytes: ByteArray, id: String) {
        var n = root
        for (b in bytes) n = n.children.getOrPut(b) { Node() }
        n.terminalId = id
        n.terminalDesc = String(bytes, Charsets.US_ASCII)
    }

    /** Walks the trie from position `start`; returns the first (shortest) terminal reached. */
    fun matchAt(buf: ByteArray, start: Int, len: Int): Pair<String, String>? {
        var n = root
        var i = start
        while (i < len) {
            n = n.children[buf[i]] ?: return null
            val id = n.terminalId
            if (id != null) {
                // Require a descriptor boundary ('/', ';', '$') so "Lcom/adjust" does not match "Lcom/adjuster".
                val next = if (i + 1 < len) buf[i + 1].toInt().toChar() else '/'
                if (next == '/' || next == ';' || next == '$') return id to (n.terminalDesc ?: id)
                // otherwise continue to allow a longer pattern to match
            }
            i++
        }
        return null
    }
}
