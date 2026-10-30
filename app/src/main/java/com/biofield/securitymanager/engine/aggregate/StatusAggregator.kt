package com.biofield.securitymanager.engine.aggregate

import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.HomeStatus
import com.biofield.securitymanager.model.Severity

/**
 * Pure aggregation of CheckResults into the Home status and the top-N actionable findings.
 * Deterministic ordering: severity desc, then confidence desc (null treated as 0.5), then recency desc.
 */
object StatusAggregator {

    fun homeStatus(results: List<CheckResult>): HomeStatus {
        if (results.isEmpty()) return HomeStatus.UNKNOWN
        val actionable = results.filter { it.status == CheckStatus.ATTENTION }
        return when {
            actionable.any { it.severity == Severity.CRITICAL } -> HomeStatus.CRITICAL
            actionable.any { it.severity >= Severity.LOW } -> HomeStatus.NEEDS_ATTENTION
            else -> HomeStatus.GOOD
        }
    }

    fun topFindings(results: List<CheckResult>, limit: Int = 3): List<CheckResult> =
        results.filter { it.status == CheckStatus.ATTENTION && it.severity >= Severity.LOW }
            .sortedWith(
                compareByDescending<CheckResult> { it.severity.ordinal }
                    .thenByDescending { it.confidence ?: 0.5f }
                    .thenByDescending { it.timestamp }
                    .thenBy { it.checkId },
            )
            .take(limit)

    fun counts(results: List<CheckResult>): StatusCounts = StatusCounts(
        pass = results.count { it.status == CheckStatus.PASS },
        attention = results.count { it.status == CheckStatus.ATTENTION },
        unavailable = results.count { it.status == CheckStatus.UNAVAILABLE || it.status == CheckStatus.ERROR },
        critical = results.count { it.status == CheckStatus.ATTENTION && it.severity == Severity.CRITICAL },
    )
}

data class StatusCounts(val pass: Int, val attention: Int, val unavailable: Int, val critical: Int)
