package com.biofield.securitymanager.data.repo

import com.biofield.securitymanager.data.db.FindingEntity
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.Evidence
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.model.HarmCategory
import com.biofield.securitymanager.model.Severity
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import javax.inject.Inject
import javax.inject.Singleton

/** A finding as shown in the UI: the CheckResult plus its row id for "Verify again". */
data class Finding(val id: Long, val runId: Long, val result: CheckResult, val firstSeenAt: Long)

@Singleton
class FindingMapper @Inject constructor(private val json: Json) {

    fun toEntity(r: CheckResult, runId: Long, current: Boolean, firstSeenAt: Long): FindingEntity = FindingEntity(
        runId = runId,
        checkId = r.checkId,
        packageName = r.packageName,
        subject = r.subject,
        status = r.status.name,
        severity = r.severity.name,
        harm = r.harm.name,
        confidence = r.confidence,
        evidenceJson = json.encodeToString(ListSerializer(Evidence.serializer()), r.evidence),
        fixActionJson = r.fixAction?.let { json.encodeToString(FixAction.serializer(), it) },
        explanationKey = r.explanationKey,
        detail = r.detail,
        timestamp = r.timestamp,
        current = current,
        firstSeenAt = firstSeenAt,
    )

    fun toFinding(e: FindingEntity): Finding = Finding(
        id = e.id,
        runId = e.runId,
        firstSeenAt = e.firstSeenAt,
        result = CheckResult(
            checkId = e.checkId,
            status = runCatching { CheckStatus.valueOf(e.status) }.getOrDefault(CheckStatus.ERROR),
            severity = runCatching { Severity.valueOf(e.severity) }.getOrDefault(Severity.INFO),
            harm = runCatching { HarmCategory.valueOf(e.harm) }.getOrDefault(HarmCategory.DEVICE),
            evidence = runCatching { json.decodeFromString(ListSerializer(Evidence.serializer()), e.evidenceJson) }.getOrDefault(emptyList()),
            confidence = e.confidence,
            timestamp = e.timestamp,
            fixAction = e.fixActionJson?.let { runCatching { json.decodeFromString(FixAction.serializer(), it) }.getOrNull() },
            explanationKey = e.explanationKey,
            packageName = e.packageName,
            subject = e.subject,
            detail = e.detail,
        ),
    )
}
