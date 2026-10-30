package com.biofield.securitymanager.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import com.biofield.securitymanager.work.PackageChangeWorker

/**
 * Registered at runtime from the Application (PACKAGE_* broadcasts are not delivered to manifest receivers on
 * API 26+ unless the package is referenced). Hands the event to an expedited worker; never does I/O itself.
 */
class PackageChangeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg == context.packageName) return
        val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
        val action = when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED -> if (replacing) PackageChangeWorker.ACTION_UPDATED else PackageChangeWorker.ACTION_ADDED
            Intent.ACTION_PACKAGE_REPLACED -> PackageChangeWorker.ACTION_UPDATED
            Intent.ACTION_PACKAGE_REMOVED -> if (replacing) return else PackageChangeWorker.ACTION_REMOVED
            Intent.ACTION_PACKAGE_FULLY_REMOVED -> PackageChangeWorker.ACTION_REMOVED
            else -> return
        }
        val builder = OneTimeWorkRequestBuilder<PackageChangeWorker>()
            .setInputData(Data.Builder().putString(PackageChangeWorker.KEY_PACKAGE, pkg).putString(PackageChangeWorker.KEY_ACTION, action).build())
        // On API 31+ expedited work is a JobScheduler job with its own quota; below that WorkManager would have to
        // start a foreground service (and show a notification) for every install. On-install triage takes a few
        // seconds, so on Android 8–11 it runs as ordinary work instead: same result, no service, no notification.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) builder.setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
        val req = builder.build()
        WorkManager.getInstance(context).enqueueUniqueWork("pkg-change-$pkg", ExistingWorkPolicy.REPLACE, req)
    }

    companion object {
        private var registered: PackageChangeReceiver? = null

        fun register(context: Context) {
            if (registered != null) return
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
                addDataScheme("package")
            }
            val r = PackageChangeReceiver()
            try {
                // Package broadcasts are protected system broadcasts; NOT_EXPORTED still receives them and
                // satisfies the API 34+ flag requirement.
                ContextCompat.registerReceiver(context.applicationContext, r, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                registered = r
            } catch (_: Exception) {
                // Defensive: registration failure only disables on-install triage; scheduled scans still run.
            }
        }
    }
}
