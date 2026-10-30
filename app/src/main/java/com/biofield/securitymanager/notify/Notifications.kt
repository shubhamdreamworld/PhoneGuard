package com.biofield.securitymanager.notify

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.biofield.securitymanager.MainActivity
import com.biofield.securitymanager.R
import com.biofield.securitymanager.engine.digest.DigestSummary
import com.biofield.securitymanager.model.CheckResult
import com.biofield.securitymanager.model.Severity
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * One high-importance channel for critical findings, a low-importance one for scan progress/status,
 * and a default one for smishing advisories. Routine notifications are silent (roadmap 6.4 rule 1).
 */
@Singleton
class Notifications @Inject constructor(@ApplicationContext private val context: Context) {

    fun canPost(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun notifyNewFindings(findings: List<CheckResult>) {
        if (!canPost() || findings.isEmpty()) return
        val critical = findings.any { it.severity == Severity.CRITICAL }
        val channel = if (critical) CHANNEL_CRITICAL else CHANNEL_STATUS
        val title = if (critical) context.getString(R.string.notif_critical_title) else context.getString(R.string.notif_attention_title)
        val text = context.resources.getQuantityString(R.plurals.notif_new_findings, findings.size, findings.size)
        val first = findings.first()
        val body = (first.subject?.let { "$it: " } ?: "") + text
        // Polymorphic variant: rotate the icon/colour accent per incident so repeated criticals do not look identical.
        val variant = (System.currentTimeMillis() / 1000 % 4).toInt()
        val builder = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setColor(VARIANT_COLORS[variant])
            .setContentIntent(mainIntent("home"))
            .setAutoCancel(true)
            .setPriority(if (critical) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_LOW)
            .setCategory(if (critical) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_STATUS)
        if (!critical) builder.setSilent(true)
        post(ID_FINDINGS, builder.build())
    }

    /** Weekly digest (roadmap R1): one silent notification on its own channel, summarising the week, never a verdict. */
    fun notifyDigest(d: DigestSummary) {
        if (!canPost() || d.isEmpty) return
        val r = context.resources
        val parts = buildList {
            if (d.newFindings > 0) add(r.getQuantityString(R.plurals.digest_findings, d.newFindings, d.newFindings))
            if (d.permissionGrants > 0) add(r.getQuantityString(R.plurals.digest_grants, d.permissionGrants, d.permissionGrants))
            if (d.appsInstalled > 0) add(r.getQuantityString(R.plurals.digest_installs, d.appsInstalled, d.appsInstalled))
            if (d.iconsHidden > 0) add(r.getQuantityString(R.plurals.digest_hidden, d.iconsHidden, d.iconsHidden))
        }
        val body = parts.joinToString(" · ")
        val review = if (d.reviewApps.isNotEmpty()) context.getString(R.string.digest_review, d.reviewApps.joinToString(", ")) else null
        val n = NotificationCompat.Builder(context, CHANNEL_DIGEST)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.digest_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(listOfNotNull(body, review).joinToString("\n")))
            .setContentIntent(mainIntent("history"))
            .setAutoCancel(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .build()
        post(ID_DIGEST, n)
    }

    fun notifySmishingAdvisory(verdictText: String, preview: String) {
        if (!canPost()) return
        val n = NotificationCompat.Builder(context, CHANNEL_ADVISORY)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(verdictText)
            .setContentText(preview)
            .setStyle(NotificationCompat.BigTextStyle().bigText(preview))
            .setContentIntent(mainIntent("smishing"))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .build()
        post(ID_SMISHING, n)
    }

    fun scanProgressNotification(contentText: String, progress: Int, max: Int, cancelIntent: PendingIntent): android.app.Notification =
        NotificationCompat.Builder(context, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_scan_running))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setProgress(max, progress, max <= 0)
            .setContentIntent(mainIntent("scan"))
            .addAction(0, context.getString(R.string.action_cancel), cancelIntent)
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .build()

    /** Silent foreground notification for the expedited package-change worker on API < 31 (see PackageChangeWorker). */
    fun packageChangeNotification(): android.app.Notification =
        NotificationCompat.Builder(context, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_checking_app))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setProgress(0, 0, true)
            .setContentIntent(mainIntent("home"))
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .build()

    private fun mainIntent(destination: String): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(MainActivity.EXTRA_DESTINATION, destination)
        }
        return PendingIntent.getActivity(context, destination.hashCode(), intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    private fun post(id: Int, n: android.app.Notification) {
        try {
            NotificationManagerCompat.from(context).notify(id, n)
        } catch (_: SecurityException) {
            // Permission revoked between check and post; nothing to do.
        }
    }

    companion object {
        const val CHANNEL_CRITICAL = "critical"
        const val CHANNEL_STATUS = "status"
        const val CHANNEL_ADVISORY = "advisory"
        const val CHANNEL_DIGEST = "digest"
        const val ID_FINDINGS = 1001
        const val ID_SMISHING = 1002
        const val ID_SCAN_PROGRESS = 1003
        const val ID_PACKAGE_CHANGE = 1004
        const val ID_DIGEST = 1005
        private val VARIANT_COLORS = intArrayOf(0xFFB3261E.toInt(), 0xFF8C1D18.toInt(), 0xFFD84315.toInt(), 0xFF6D1B7B.toInt())

        fun createChannels(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_CRITICAL, context.getString(R.string.channel_critical), NotificationManager.IMPORTANCE_HIGH).apply {
                    description = context.getString(R.string.channel_critical_desc)
                },
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_STATUS, context.getString(R.string.channel_status), NotificationManager.IMPORTANCE_LOW).apply {
                    description = context.getString(R.string.channel_status_desc)
                },
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ADVISORY, context.getString(R.string.channel_advisory), NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = context.getString(R.string.channel_advisory_desc)
                },
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_DIGEST, context.getString(R.string.channel_digest), NotificationManager.IMPORTANCE_LOW).apply {
                    description = context.getString(R.string.channel_digest_desc)
                },
            )
        }
    }
}
