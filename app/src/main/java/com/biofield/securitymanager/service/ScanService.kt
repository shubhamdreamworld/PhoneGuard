package com.biofield.securitymanager.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.repo.ScanRepository
import com.biofield.securitymanager.data.repo.ScanState
import com.biofield.securitymanager.data.repo.ScanStateHolder
import com.biofield.securitymanager.data.repo.ScanStep
import com.biofield.securitymanager.data.repo.ScanTrigger
import com.biofield.securitymanager.notify.Notifications
import dagger.hilt.android.AndroidEntryPoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * User-initiated full scan in a `dataSync` foreground service with a real progress notification and Cancel.
 * Handles the Android 15 FGS timeout by cancelling the scan and stopping itself.
 */
@AndroidEntryPoint
class ScanService : LifecycleService() {

    @Inject lateinit var scanRepository: ScanRepository
    @Inject lateinit var stateHolder: ScanStateHolder
    @Inject lateinit var notifications: Notifications

    private var scanJob: Job? = null
    private var progressJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        when (intent?.action) {
            ACTION_CANCEL -> { cancelAndStop(); return START_NOT_STICKY }
            ACTION_START, null -> {}
        }
        if (scanJob?.isActive == true) return START_NOT_STICKY
        if (!startForegroundCompat(getString(R.string.scan_step_device), 0, 0)) {
            // Promotion refused (background start on API 31+). Running on as a plain started service after
            // startForegroundService() would raise RemoteServiceException within 5 s, so report and stop instead.
            stateHolder.update(ScanState.Failed("ForegroundServiceStartNotAllowed"))
            stopSelf()
            return START_NOT_STICKY
        }
        progressJob = lifecycleScope.launch {
            stateHolder.state.collectLatest { s ->
                if (s is ScanState.Running) {
                    val (text, done, total) = describe(s)
                    val n = notifications.scanProgressNotification(text, done, total, cancelIntent())
                    try { startForeground(Notifications.ID_SCAN_PROGRESS, n) } catch (_: Exception) { }
                }
            }
        }
        scanJob = lifecycleScope.launch(Dispatchers.IO) {
            try {
                scanRepository.runFullScan(ScanTrigger.MANUAL)
            } catch (_: CancellationException) {
                // state already set by repository
            } catch (_: IllegalStateException) {
                // another scan is running (e.g. the scheduled worker); keep its state
            } catch (_: Exception) {
                // state already set to Failed by repository
            } finally {
                stopSelfSafely()
            }
        }
        return START_NOT_STICKY
    }

    private fun describe(s: ScanState.Running): Triple<String, Int, Int> {
        val step = when (s.step) {
            ScanStep.DEVICE_CHECKS -> getString(R.string.scan_step_device)
            ScanStep.INVENTORY -> getString(R.string.scan_step_inventory)
            ScanStep.APP_ANALYSIS -> getString(R.string.scan_step_apps)
            ScanStep.TRACKERS -> getString(R.string.scan_step_trackers)
            ScanStep.SAVING -> getString(R.string.scan_step_saving)
        }
        val text = if (s.total > 0) "$step · ${s.done}/${s.total} · ${s.currentLabel}" else step
        return Triple(text, s.done, s.total)
    }

    /** Promotes to a dataSync foreground service; false when the system refuses (the caller must then stop). */
    private fun startForegroundCompat(text: String, progress: Int, max: Int): Boolean {
        val n = notifications.scanProgressNotification(text, progress, max, cancelIntent())
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        return try {
            ServiceCompat.startForeground(this, Notifications.ID_SCAN_PROGRESS, n, type)
            true
        } catch (_: Exception) {
            // ForegroundServiceStartNotAllowedException on API 31+ when started from the background; the UI only
            // starts us while visible, so this is defensive.
            false
        }
    }

    private fun cancelIntent(): PendingIntent {
        val i = Intent(this, ScanService::class.java).setAction(ACTION_CANCEL)
        return PendingIntent.getService(this, 1, i, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    private fun cancelAndStop() {
        scanJob?.cancel()
        stopSelfSafely()
    }

    private fun stopSelfSafely() {
        progressJob?.cancel()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    // Android 14 calls the single-argument form, Android 15+ the two-argument form; both must stop the service
    // cleanly or the system raises a RemoteServiceException.
    override fun onTimeout(startId: Int) {
        cancelAndStop()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        cancelAndStop()
    }

    override fun onDestroy() {
        scanJob?.cancel()
        progressJob?.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.biofield.securitymanager.action.START_SCAN"
        const val ACTION_CANCEL = "com.biofield.securitymanager.action.CANCEL_SCAN"

        fun start(context: Context) {
            val i = Intent(context, ScanService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, i)
        }

        fun cancel(context: Context) {
            context.startService(Intent(context, ScanService::class.java).setAction(ACTION_CANCEL))
        }
    }
}
