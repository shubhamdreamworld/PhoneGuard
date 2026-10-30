package com.biofield.securitymanager.ui.common

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import com.biofield.securitymanager.R
import com.biofield.securitymanager.model.FixAction

/** Intent builders for every FixAction, each with a fallback chain so the button always does something. */
object SettingsDeepLinks {

    fun perform(context: Context, action: FixAction): Boolean = when (action) {
        is FixAction.OpenSettings -> openSettings(context, action.intentAction, action.packageName)
        is FixAction.Uninstall -> uninstall(context, action.packageName)
        is FixAction.OpenAppInfo -> openAppInfo(context, action.packageName)
        is FixAction.OpenPlayStore -> openPlayStore(context)
        is FixAction.Instructions -> false // rendered inline by the card
    }

    fun openSettings(context: Context, action: String, pkg: String? = null): Boolean {
        val candidates = mutableListOf<Intent>()
        when (action) {
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES -> {
                if (pkg != null) candidates += Intent(action, Uri.parse("package:$pkg"))
                candidates += Intent(action)
            }
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION -> {
                if (pkg != null) candidates += Intent(action, Uri.parse("package:$pkg"))
                candidates += Intent(action)
            }
            "com.google.android.gms.settings.VERIFY_APPS_SETTINGS" -> {
                candidates += Intent(action)
                candidates += Intent(Settings.ACTION_SECURITY_SETTINGS)
            }
            "android.settings.SYSTEM_UPDATE_SETTINGS" -> {
                candidates += Intent(action)
                candidates += Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)
            }
            "android.settings.NOTIFICATION_SETTINGS" -> {
                candidates += Intent(action)
                candidates += Intent(Settings.ACTION_SOUND_SETTINGS)
            }
            Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS -> {
                candidates += Intent(action)
                candidates += Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)
            }
            else -> candidates += Intent(action)
        }
        candidates += Intent(Settings.ACTION_SETTINGS)
        return launchFirst(context, candidates)
    }

    fun openAppInfo(context: Context, pkg: String): Boolean = launchFirst(
        context,
        listOf(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")), Intent(Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS)),
    )

    fun uninstall(context: Context, pkg: String): Boolean = launchFirst(
        context,
        listOf(
            @Suppress("DEPRECATION") Intent(Intent.ACTION_UNINSTALL_PACKAGE, Uri.parse("package:$pkg")),
            Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")),
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")),
        ),
    )

    fun openPlayStore(context: Context): Boolean = launchFirst(
        context,
        listOf(
            Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=${context.packageName}")).setPackage("com.android.vending"),
            Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=${context.packageName}")),
        ),
    )

    fun openUsageAccess(context: Context) = openSettings(context, Settings.ACTION_USAGE_ACCESS_SETTINGS)
    fun openNotificationListenerSettings(context: Context) = openSettings(context, Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
    fun openAppNotificationSettings(context: Context): Boolean {
        val i = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        } else Intent(Settings.ACTION_SETTINGS)
        return launchFirst(context, listOf(i, Intent(Settings.ACTION_SETTINGS)))
    }

    /** "Verify: this app has no Internet permission" - opens the system app-info page for PhoneGuard itself. */
    fun openOwnAppInfo(context: Context) = openAppInfo(context, context.packageName)

    fun dial(context: Context, number: String): Boolean = launchFirst(context, listOf(Intent(Intent.ACTION_DIAL, Uri.parse("tel:$number"))))

    private fun launchFirst(context: Context, intents: List<Intent>): Boolean {
        for (i in intents) {
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            try {
                context.startActivity(i)
                return true
            } catch (_: ActivityNotFoundException) {
            } catch (_: SecurityException) {
            } catch (_: IllegalArgumentException) {
            }
        }
        Toast.makeText(context, R.string.error_no_settings_screen, Toast.LENGTH_SHORT).show()
        return false
    }
}
