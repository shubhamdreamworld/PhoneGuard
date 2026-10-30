package com.biofield.securitymanager

import android.app.Application
import androidx.hilt.work.HiltWorkerFactory
import androidx.work.Configuration
import com.biofield.securitymanager.data.db.ScanRunDao
import com.biofield.securitymanager.data.repo.ScanStateHolder
import com.biofield.securitymanager.notify.Notifications
import com.biofield.securitymanager.receiver.PackageChangeReceiver
import com.biofield.securitymanager.work.WorkScheduler
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltAndroidApp
class PhoneGuardApp : Application(), Configuration.Provider {
    @Inject lateinit var workerFactory: HiltWorkerFactory
    @Inject lateinit var workScheduler: WorkScheduler
    @Inject lateinit var scanRunDao: ScanRunDao
    @Inject lateinit var scanStateHolder: ScanStateHolder

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder().setWorkerFactory(workerFactory).build()

    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        // Package-change broadcasts must be registered at runtime on API 26+ (implicit broadcast limits).
        PackageChangeReceiver.register(this)
        workScheduler.ensureScheduled()
        // A run left in RUNNING state means the process died mid-scan; mark it cancelled so History is honest.
        appScope.launch { if (!scanStateHolder.isRunning) runCatching { scanRunDao.cancelStale(System.currentTimeMillis()) } }
    }
}
