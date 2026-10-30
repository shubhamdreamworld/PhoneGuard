package com.biofield.securitymanager.work

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.data.repo.AppInventoryRepository
import com.biofield.securitymanager.engine.digest.DigestComposer
import com.biofield.securitymanager.data.repo.ScanRepository
import com.biofield.securitymanager.data.repo.ScanTrigger
import com.biofield.securitymanager.notify.Notifications
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.time.Duration
import java.time.LocalDateTime
import java.time.LocalTime
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

/** Daily full scan (no network constraint because there is no network). */
@HiltWorker
class ScheduledScanWorker @AssistedInject constructor(
    @Assisted ctx: Context,
    @Assisted params: WorkerParameters,
    private val scanRepository: ScanRepository,
    private val settings: SettingsRepository,
) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        if (!settings.current().scheduledScanEnabled) return Result.success()
        return try {
            // WorkManager stops a worker after 10 minutes. Device checks, inventory and triage are quick; the first
            // tracker scan of every APK is not, so it gets a budget and resumes (incrementally) on the next run.
            scanRepository.runFullScan(ScanTrigger.SCHEDULED, trackerBudgetMillis = TRACKER_BUDGET_MS)
            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (_: IllegalStateException) {
            Result.retry() // a manual scan is running
        } catch (_: Exception) {
            if (runAttemptCount < 2) Result.retry() else Result.failure()
        }
    }

    companion object {
        /** Wall-clock budget from scan start after which the tracker phase defers remaining APKs (worker limit is 10 min). */
        const val TRACKER_BUDGET_MS = 6L * 60 * 1000
    }
}

/** Daily permission snapshot + inventory diff; cheap (no APK reading). */
@HiltWorker
class PermissionSnapshotWorker @AssistedInject constructor(
    @Assisted ctx: Context,
    @Assisted params: WorkerParameters,
    private val inventory: AppInventoryRepository,
    private val settings: SettingsRepository,
) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        inventory.refreshAll()
        settings.setLastSnapshotAt(System.currentTimeMillis())
        Result.success()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        if (runAttemptCount < 2) Result.retry() else Result.failure()
    }
}

/** Reacts to one PACKAGE_* broadcast: refreshes that app, triages it and records the change. */
@HiltWorker
class PackageChangeWorker @AssistedInject constructor(
    @Assisted ctx: Context,
    @Assisted params: WorkerParameters,
    private val scanRepository: ScanRepository,
    private val inventory: AppInventoryRepository,
    private val notifications: Notifications,
) : CoroutineWorker(ctx, params) {
    /**
     * Kept as a safety net: since 1.2.0 the receiver only marks the request expedited on API 31+, where expedited
     * work is a JobScheduler job and this method is never called. Should WorkManager ever take the foreground-service
     * path (API < 31), the default implementation would throw; this returns a silent status-channel notification.
     */
    override suspend fun getForegroundInfo(): ForegroundInfo =
        ForegroundInfo(Notifications.ID_PACKAGE_CHANGE, notifications.packageChangeNotification())

    override suspend fun doWork(): Result {
        val pkg = inputData.getString(KEY_PACKAGE) ?: return Result.failure()
        val action = inputData.getString(KEY_ACTION) ?: ACTION_UPDATED
        return try {
            when (action) {
                ACTION_REMOVED -> inventory.refreshOne(pkg)
                else -> scanRepository.analyzeInstalledPackage(pkg)
            }
            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            Result.failure()
        }
    }

    companion object {
        const val KEY_PACKAGE = "package"
        const val KEY_ACTION = "action"
        const val ACTION_ADDED = "ADDED"
        const val ACTION_UPDATED = "UPDATED"
        const val ACTION_REMOVED = "REMOVED"
    }
}

/**
 * Roadmap R1: one calm weekly notification summarising new findings, permission grants, installs and icon hiding
 * since the previous digest. Nothing to say → no notification. Runs when charging and the battery is not low.
 */
@HiltWorker
class DigestWorker @AssistedInject constructor(
    @Assisted ctx: Context,
    @Assisted params: WorkerParameters,
    private val changeEventDao: ChangeEventDao,
    private val settings: SettingsRepository,
    private val notifications: Notifications,
) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        val s = settings.current()
        if (s.weeklyDigestEnabled && s.notificationsEnabled) {
            val now = System.currentTimeMillis()
            val since = if (s.lastDigestAt > 0) s.lastDigestAt else now - WINDOW_MS
            val summary = DigestComposer.compose(changeEventDao.since(since), since)
            if (!summary.isEmpty) notifications.notifyDigest(summary)
            settings.setLastDigestAt(now)
        }
        Result.success()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        if (runAttemptCount < 2) Result.retry() else Result.failure()
    }

    companion object {
        const val WINDOW_MS = 7L * 24 * 60 * 60 * 1000
    }
}

@Singleton
class WorkScheduler @Inject constructor(
    @ApplicationContext private val context: Context,
    private val settings: SettingsRepository,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    // Resolved lazily: WorkManager is initialised on demand through the Application's Configuration.Provider,
    // which must be fully injected before the first getInstance() call.
    private val workManager: WorkManager get() = WorkManager.getInstance(context)

    /** Called from Application.onCreate; idempotent (KEEP policy) so it never resets the schedule on every launch. */
    fun ensureScheduled() {
        scope.launch {
            val s = settings.settings.first()
            scheduleSnapshot()
            if (s.scheduledScanEnabled) scheduleScan(s.scheduledScanHour, ExistingPeriodicWorkPolicy.KEEP) else workManager.cancelUniqueWork(SCAN_WORK)
            if (s.weeklyDigestEnabled) scheduleDigest(ExistingPeriodicWorkPolicy.KEEP) else workManager.cancelUniqueWork(DIGEST_WORK)
        }
    }

    /** Called when the user toggles the weekly digest. */
    fun rescheduleDigest(enabled: Boolean) {
        if (!enabled) { workManager.cancelUniqueWork(DIGEST_WORK); return }
        scheduleDigest(ExistingPeriodicWorkPolicy.UPDATE)
    }

    private fun scheduleDigest(policy: ExistingPeriodicWorkPolicy) {
        // Charging + battery not low approximates the roadmap's "idle and charging" opportune moment without the
        // OEM-dependent device-idle constraint, which can starve a 7-day periodic job entirely.
        val constraints = Constraints.Builder().setRequiresCharging(true).setRequiresBatteryNotLow(true).build()
        val req = PeriodicWorkRequestBuilder<DigestWorker>(7, TimeUnit.DAYS, 1, TimeUnit.DAYS)
            .setConstraints(constraints)
            .setInitialDelay(Duration.ofDays(7))
            .build()
        workManager.enqueueUniquePeriodicWork(DIGEST_WORK, policy, req)
    }

    /** Called when the user changes the toggle or time; replaces the existing schedule. */
    fun rescheduleScan(enabled: Boolean, hour: Int) {
        if (!enabled) { workManager.cancelUniqueWork(SCAN_WORK); return }
        scheduleScan(hour, ExistingPeriodicWorkPolicy.UPDATE)
    }

    private fun scheduleScan(hour: Int, policy: ExistingPeriodicWorkPolicy) {
        val constraints = Constraints.Builder().setRequiresBatteryNotLow(true).build()
        val req = PeriodicWorkRequestBuilder<ScheduledScanWorker>(24, TimeUnit.HOURS, 2, TimeUnit.HOURS)
            .setConstraints(constraints)
            .setInitialDelay(delayUntil(hour))
            .build()
        workManager.enqueueUniquePeriodicWork(SCAN_WORK, policy, req)
    }

    private fun scheduleSnapshot() {
        val req = PeriodicWorkRequestBuilder<PermissionSnapshotWorker>(24, TimeUnit.HOURS, 6, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build())
            .setInitialDelay(Duration.ofHours(12))
            .build()
        workManager.enqueueUniquePeriodicWork(SNAPSHOT_WORK, ExistingPeriodicWorkPolicy.KEEP, req)
    }

    companion object {
        const val SCAN_WORK = "scheduled-scan"
        const val SNAPSHOT_WORK = "permission-snapshot"
        const val DIGEST_WORK = "weekly-digest"

        fun delayUntil(hour: Int, now: LocalDateTime = LocalDateTime.now()): Duration {
            var target = now.toLocalDate().atTime(LocalTime.of(hour.coerceIn(0, 23), 0))
            if (!target.isAfter(now)) target = target.plusDays(1)
            return Duration.between(now, target)
        }
    }
}
