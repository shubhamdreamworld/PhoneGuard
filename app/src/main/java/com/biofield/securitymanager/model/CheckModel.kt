package com.biofield.securitymanager.model

import kotlinx.serialization.Serializable

/** Outcome of a single check. `SUPPORTED` means the check ran but has no pass/attention meaning (informational). */
enum class CheckStatus { SUPPORTED, PASS, ATTENTION, UNAVAILABLE, ERROR }

enum class Severity { INFO, LOW, HIGH, CRITICAL }

enum class HarmCategory { PRIVACY, DEVICE, MONEY }

/** A single piece of evidence shown under "What we found". */
@Serializable
data class Evidence(
    val label: String,
    val value: String,
    val source: String = "",
)

/**
 * The fix action for a finding. Each variant maps to an Android Settings deep link (with a fallback),
 * an uninstall intent, or static instructions. Never asks for OTPs, credentials, Device Admin or Accessibility.
 */
@Serializable
sealed class FixAction {
    @Serializable data class OpenSettings(val intentAction: String, val packageName: String? = null) : FixAction()
    @Serializable data class Uninstall(val packageName: String) : FixAction()
    @Serializable data class OpenAppInfo(val packageName: String) : FixAction()
    @Serializable data class Instructions(val key: String) : FixAction()
    @Serializable data object OpenPlayStore : FixAction()
}

/**
 * Typed result of one check. The UI renders it as the five-part card:
 * What we checked -> What we found -> Why it matters -> Fix -> Verify again.
 *
 * `confidence` is 0..1 and is only set when the check can genuinely estimate it; null means "not estimated".
 */
@Serializable
data class CheckResult(
    val checkId: String,
    val status: CheckStatus,
    val severity: Severity,
    val harm: HarmCategory,
    val evidence: List<Evidence> = emptyList(),
    val confidence: Float? = null,
    val timestamp: Long = System.currentTimeMillis(),
    val fixAction: FixAction? = null,
    /** Key used to look up "what we checked / what we found / why it matters" text (EN/HI). */
    val explanationKey: String = checkId,
    /** Package this result is about, or null for device-level checks. */
    val packageName: String? = null,
    /** Optional human-readable subject (e.g. app label) for the card title. */
    val subject: String? = null,
    /** Optional free-text detail for the "What we found" section (already localised when produced by rules). */
    val detail: String? = null,
) {
    val isActionable: Boolean get() = status == CheckStatus.ATTENTION && severity >= Severity.LOW
}

/** The single Home status. Positive safety framing: Good / Needs attention / Critical. */
enum class HomeStatus { GOOD, NEEDS_ATTENTION, CRITICAL, UNKNOWN }
