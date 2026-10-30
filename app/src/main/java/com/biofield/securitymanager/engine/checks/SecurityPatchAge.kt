package com.biofield.securitymanager.engine.checks

import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit

/** Pure helper: parses `Build.VERSION.SECURITY_PATCH` ("YYYY-MM-DD") and classifies its age. */
object SecurityPatchAge {
    const val ATTENTION_DAYS = 90
    const val CRITICAL_DAYS = 365

    enum class Level { OK, ATTENTION, CRITICAL, UNKNOWN }

    fun ageDays(patch: String?, today: LocalDate = LocalDate.now()): Long? {
        if (patch.isNullOrBlank()) return null
        return try {
            // Some OEMs ship "YYYY-MM" only.
            val date = if (patch.length == 7) LocalDate.parse("$patch-01") else LocalDate.parse(patch)
            ChronoUnit.DAYS.between(date, today).coerceAtLeast(0)
        } catch (_: DateTimeParseException) {
            null
        }
    }

    fun level(ageDays: Long?): Level = when {
        ageDays == null -> Level.UNKNOWN
        ageDays > CRITICAL_DAYS -> Level.CRITICAL
        ageDays > ATTENTION_DAYS -> Level.ATTENTION
        else -> Level.OK
    }
}
