package com.biofield.securitymanager.service

import android.app.Notification
import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.data.repo.SmishingRepository
import com.biofield.securitymanager.engine.smishing.SmishingVerdict
import com.biofield.securitymanager.notify.Notifications
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * Optional, opt-in. Runs the same on-device smishing checker on notifications posted by messaging apps and posts
 * an advisory. Never stores raw message text (only a hash + 120-char preview in the local history), never reads
 * OTPs from other apps' notifications for any other purpose, and does nothing unless the user opted in.
 */
@AndroidEntryPoint
class SmsNotificationListenerService : NotificationListenerService() {

    @Inject lateinit var smishing: SmishingRepository
    @Inject lateinit var settings: SettingsRepository
    @Inject lateinit var notifications: Notifications

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val recentHashes = ArrayDeque<Int>()

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName) return
        if (sbn.packageName !in MESSAGING_PACKAGES) return
        val extras = sbn.notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = (extras.getCharSequence(Notification.EXTRA_BIG_TEXT) ?: extras.getCharSequence(Notification.EXTRA_TEXT))?.toString().orEmpty()
        if (text.isBlank()) return
        val h = (title + text).hashCode()
        synchronized(recentHashes) {
            if (h in recentHashes) return
            recentHashes.addLast(h)
            while (recentHashes.size > 50) recentHashes.removeFirst()
        }
        scope.launch {
            if (!settings.current().listenerOptIn) return@launch
            val result = smishing.analyze(text)
            if (result.verdict != SmishingVerdict.NO_RED_FLAGS) {
                // Only flagged messages leave a trace (hash + 120-char preview). Clean chat messages are analysed
                // in memory and dropped, as the disclosure screen promises.
                smishing.record(text, "LISTENER", result)
                val verdictText = getString(if (result.verdict == SmishingVerdict.LIKELY_SCAM) R.string.smishing_verdict_scam else R.string.smishing_verdict_suspicious)
                notifications.notifySmishingAdvisory(getString(R.string.listener_advisory_title, verdictText), text.take(140))
            }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        /** SMS and chat apps whose notifications are checked. */
        val MESSAGING_PACKAGES = setOf(
            "com.google.android.apps.messaging", "com.android.mms", "com.samsung.android.messaging", "com.android.messaging",
            "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "com.truecaller", "com.miui.sms", "com.oneplus.mms",
            "com.facebook.orca", "com.instagram.android", "com.google.android.gm", "com.microsoft.office.outlook",
        )

        fun isEnabled(context: Context): Boolean {
            val flat = try { Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners") } catch (_: Exception) { null } ?: return false
            val me = ComponentName(context, SmsNotificationListenerService::class.java)
            return flat.split(':').any { ComponentName.unflattenFromString(it) == me }
        }
    }
}
