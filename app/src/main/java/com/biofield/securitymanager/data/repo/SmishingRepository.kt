package com.biofield.securitymanager.data.repo

import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.SmishingCheckEntity
import com.biofield.securitymanager.data.db.SmishingDao
import com.biofield.securitymanager.engine.smishing.SmishingAnalyzer
import com.biofield.securitymanager.engine.smishing.SmishingReason
import com.biofield.securitymanager.engine.smishing.SmishingResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SmishingRepository @Inject constructor(
    private val loader: BundledDatabaseLoader,
    private val dao: SmishingDao,
    private val json: Json,
) {
    private var analyzer: SmishingAnalyzer? = null

    private suspend fun analyzer(): SmishingAnalyzer = analyzer ?: run {
        val db = loader.get()
        SmishingAnalyzer(db.lexicon, db.urlHeuristics, db.brands).also { analyzer = it }
    }

    suspend fun analyze(text: String): SmishingResult = withContext(Dispatchers.Default) { analyzer().analyze(text) }

    /** Analyzes and records the check. The raw text is never stored; only a hash and a short preview. */
    suspend fun analyzeAndRecord(text: String, source: String): SmishingResult = withContext(Dispatchers.IO) {
        val result = analyze(text)
        record(text, source, result)
        result
    }

    /** Stores one check in local history: hash + 120-char preview + verdict, never the full text. */
    suspend fun record(text: String, source: String, result: SmishingResult) = withContext(Dispatchers.IO) {
        dao.insert(
            SmishingCheckEntity(
                textHash = sha256(text.trim()),
                preview = text.trim().take(120),
                verdict = result.verdict.name,
                score = result.score,
                reasonsJson = json.encodeToString(ListSerializer(SmishingReason.serializer()), result.reasons),
                urlsJson = json.encodeToString(ListSerializer(String.serializer()), result.urls),
                source = source,
                at = System.currentTimeMillis(),
            ),
        )
    }

    fun observeRecent(limit: Int = 50): Flow<List<SmishingCheckEntity>> = dao.observeRecent(limit)

    fun decodeReasons(e: SmishingCheckEntity): List<SmishingReason> =
        runCatching { json.decodeFromString(ListSerializer(SmishingReason.serializer()), e.reasonsJson) }.getOrDefault(emptyList())

    private fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
}
