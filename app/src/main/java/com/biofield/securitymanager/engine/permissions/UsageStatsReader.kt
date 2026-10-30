package com.biofield.securitymanager.engine.permissions

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import android.os.Process
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/** Optional usage-access reader. Returns null whenever Usage Access is not granted. */
@Singleton
class UsageStatsReader @Inject constructor(@ApplicationContext private val context: Context) {

    fun hasUsageAccess(): Boolean = try {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        mode == AppOpsManager.MODE_ALLOWED
    } catch (_: Exception) {
        false
    }

    /** packageName -> lastTimeUsed (epoch millis) within the last `days`. Null if unavailable. */
    suspend fun lastUsedMap(days: Int = 30): Map<String, Long>? = withContext(Dispatchers.IO) {
        if (!hasUsageAccess()) return@withContext null
        try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val start = now - days.toLong() * 24 * 60 * 60 * 1000
            usm.queryAndAggregateUsageStats(start, now).mapValues { it.value.lastTimeUsed }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        const val UNUSED_DAYS = 30
        fun isUnused(lastUsed: Long?, now: Long = System.currentTimeMillis(), days: Int = UNUSED_DAYS): Boolean =
            lastUsed == null || lastUsed <= 0 || now - lastUsed > days.toLong() * 24 * 60 * 60 * 1000
    }
}
