package com.biofield.securitymanager.ui.common

import androidx.annotation.StringRes
import com.biofield.securitymanager.R
import com.biofield.securitymanager.engine.checks.CheckIds
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.model.HarmCategory
import com.biofield.securitymanager.model.HomeStatus
import com.biofield.securitymanager.model.Severity

/** Localised copy for each check: title, "what we checked", "what we found" (pass/attention), "why it matters", fix label. */
data class CheckCopy(
    @param:StringRes val title: Int,
    @param:StringRes val checked: Int,
    @param:StringRes val foundPass: Int,
    @param:StringRes val foundAttention: Int,
    @param:StringRes val why: Int,
    @param:StringRes val fix: Int,
)

object CheckTexts {
    private val map: Map<String, CheckCopy> = mapOf(
        CheckIds.SCREEN_LOCK to CheckCopy(R.string.check_screen_lock_title, R.string.check_screen_lock_checked, R.string.check_screen_lock_pass, R.string.check_screen_lock_attention, R.string.check_screen_lock_why, R.string.fix_open_security_settings),
        CheckIds.SECURITY_PATCH to CheckCopy(R.string.check_security_patch_title, R.string.check_security_patch_checked, R.string.check_security_patch_pass, R.string.check_security_patch_attention, R.string.check_security_patch_why, R.string.fix_check_for_updates),
        CheckIds.OS_VERSION to CheckCopy(R.string.check_os_version_title, R.string.check_os_version_checked, R.string.check_os_version_pass, R.string.check_os_version_attention, R.string.check_os_version_why, R.string.fix_check_for_updates),
        CheckIds.DEVELOPER_OPTIONS to CheckCopy(R.string.check_dev_options_title, R.string.check_dev_options_checked, R.string.check_dev_options_pass, R.string.check_dev_options_attention, R.string.check_dev_options_why, R.string.fix_open_developer_options),
        CheckIds.USB_DEBUGGING to CheckCopy(R.string.check_usb_debugging_title, R.string.check_usb_debugging_checked, R.string.check_usb_debugging_pass, R.string.check_usb_debugging_attention, R.string.check_usb_debugging_why, R.string.fix_open_developer_options),
        CheckIds.UNKNOWN_SOURCES to CheckCopy(R.string.check_unknown_sources_title, R.string.check_unknown_sources_checked, R.string.check_unknown_sources_pass, R.string.check_unknown_sources_attention, R.string.check_unknown_sources_why, R.string.fix_manage_unknown_sources),
        CheckIds.STORAGE_ENCRYPTION to CheckCopy(R.string.check_encryption_title, R.string.check_encryption_checked, R.string.check_encryption_pass, R.string.check_encryption_attention, R.string.check_encryption_why, R.string.fix_open_security_settings),
        CheckIds.ACCESSIBILITY_SERVICES to CheckCopy(R.string.check_accessibility_title, R.string.check_accessibility_checked, R.string.check_accessibility_pass, R.string.check_accessibility_attention, R.string.check_accessibility_why, R.string.fix_open_accessibility),
        CheckIds.DEVICE_ADMINS to CheckCopy(R.string.check_device_admin_title, R.string.check_device_admin_checked, R.string.check_device_admin_pass, R.string.check_device_admin_attention, R.string.check_device_admin_why, R.string.fix_open_security_settings),
        CheckIds.NOTIFICATION_LISTENERS to CheckCopy(R.string.check_notif_listeners_title, R.string.check_notif_listeners_checked, R.string.check_notif_listeners_pass, R.string.check_notif_listeners_attention, R.string.check_notif_listeners_why, R.string.fix_open_notification_access),
        CheckIds.OVERLAY_APPS to CheckCopy(R.string.check_overlay_title, R.string.check_overlay_checked, R.string.check_overlay_pass, R.string.check_overlay_attention, R.string.check_overlay_why, R.string.fix_manage_overlay),
        CheckIds.ROOT to CheckCopy(R.string.check_root_title, R.string.check_root_checked, R.string.check_root_pass, R.string.check_root_attention, R.string.check_root_why, R.string.fix_instructions),
        CheckIds.PLAY_PROTECT to CheckCopy(R.string.check_play_protect_title, R.string.check_play_protect_checked, R.string.check_play_protect_pass, R.string.check_play_protect_attention, R.string.check_play_protect_why, R.string.fix_open_play_protect),
        CheckIds.LOCK_SCREEN_NOTIFICATIONS to CheckCopy(R.string.check_lockscreen_notif_title, R.string.check_lockscreen_notif_checked, R.string.check_lockscreen_notif_pass, R.string.check_lockscreen_notif_attention, R.string.check_lockscreen_notif_why, R.string.fix_open_notification_settings),
        CheckIds.DB_FRESHNESS to CheckCopy(R.string.check_db_title, R.string.check_db_checked, R.string.check_db_pass, R.string.check_db_attention, R.string.check_db_why, R.string.fix_update_app),
        CheckIds.APP_TRIAGE to CheckCopy(R.string.check_app_triage_title, R.string.check_app_triage_checked, R.string.check_app_triage_pass, R.string.check_app_triage_attention, R.string.check_app_triage_why, R.string.fix_uninstall),
        CheckIds.APP_SIGNATURE to CheckCopy(R.string.check_app_signature_title, R.string.check_app_signature_checked, R.string.check_app_signature_pass, R.string.check_app_signature_attention, R.string.check_app_signature_why, R.string.fix_uninstall),
        CheckIds.APP_STALKERWARE to CheckCopy(R.string.check_stalkerware_title, R.string.check_stalkerware_checked, R.string.check_stalkerware_pass, R.string.check_stalkerware_attention, R.string.check_stalkerware_why, R.string.fix_open_app_settings),
        CheckIds.APP_TRACKERS to CheckCopy(R.string.check_trackers_title, R.string.check_trackers_checked, R.string.check_trackers_pass, R.string.check_trackers_attention, R.string.check_trackers_why, R.string.fix_open_app_settings),
    )

    private val fallback = CheckCopy(R.string.check_generic_title, R.string.check_generic_checked, R.string.check_generic_pass, R.string.check_generic_attention, R.string.check_generic_why, R.string.fix_open_settings)

    fun copy(checkId: String): CheckCopy = map[checkId] ?: fallback

    @StringRes
    fun fixLabel(result: CheckResult): Int = when (result.fixAction) {
        is FixAction.Uninstall -> R.string.fix_uninstall
        is FixAction.OpenAppInfo -> R.string.fix_open_app_settings
        is FixAction.OpenPlayStore -> R.string.fix_update_app
        is FixAction.Instructions -> R.string.fix_instructions
        is FixAction.OpenSettings, null -> copy(result.checkId).fix
    }

    @StringRes
    fun statusLabel(status: CheckStatus): Int = when (status) {
        CheckStatus.PASS -> R.string.status_pass
        CheckStatus.ATTENTION -> R.string.status_attention
        CheckStatus.UNAVAILABLE -> R.string.status_unavailable
        CheckStatus.ERROR -> R.string.status_error
        CheckStatus.SUPPORTED -> R.string.status_info
    }

    @StringRes
    fun severityLabel(severity: Severity): Int = when (severity) {
        Severity.INFO -> R.string.severity_info
        Severity.LOW -> R.string.severity_low
        Severity.HIGH -> R.string.severity_high
        Severity.CRITICAL -> R.string.severity_critical
    }

    @StringRes
    fun harmLabel(harm: HarmCategory): Int = when (harm) {
        HarmCategory.PRIVACY -> R.string.harm_privacy
        HarmCategory.DEVICE -> R.string.harm_device
        HarmCategory.MONEY -> R.string.harm_money
    }

    @StringRes
    fun homeStatusLabel(status: HomeStatus): Int = when (status) {
        HomeStatus.GOOD -> R.string.home_status_good
        HomeStatus.NEEDS_ATTENTION -> R.string.home_status_attention
        HomeStatus.CRITICAL -> R.string.home_status_critical
        HomeStatus.UNKNOWN -> R.string.home_status_unknown
    }

    @StringRes
    fun installSourceLabel(source: String): Int = when (source) {
        "PLAY" -> R.string.source_play
        "OEM_STORE" -> R.string.source_oem_store
        "BROWSER" -> R.string.source_browser
        "MESSAGING" -> R.string.source_messaging
        "FILE_MANAGER" -> R.string.source_file_manager
        "PACKAGE_INSTALLER" -> R.string.source_package_installer
        "ADB" -> R.string.source_adb
        "SYSTEM" -> R.string.source_system
        else -> R.string.source_unknown
    }
}
