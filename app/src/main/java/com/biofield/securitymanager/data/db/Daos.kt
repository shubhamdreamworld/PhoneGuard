package com.biofield.securitymanager.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

@Dao
interface AppDao {
    @Query("SELECT * FROM apps ORDER BY label COLLATE NOCASE")
    fun observeAll(): Flow<List<AppEntity>>

    @Query("SELECT * FROM apps ORDER BY label COLLATE NOCASE")
    suspend fun getAll(): List<AppEntity>

    @Query("SELECT * FROM apps WHERE packageName = :pkg")
    suspend fun get(pkg: String): AppEntity?

    @Query("SELECT * FROM apps WHERE packageName = :pkg")
    fun observe(pkg: String): Flow<AppEntity?>

    @Upsert
    suspend fun upsertAll(apps: List<AppEntity>)

    @Query("DELETE FROM apps WHERE packageName IN (:pkgs)")
    suspend fun deleteAll(pkgs: List<String>)

    @Query("UPDATE apps SET triageVerdict = :verdict, triageRuleIds = :ruleIds WHERE packageName = :pkg")
    suspend fun updateTriage(pkg: String, verdict: String, ruleIds: String)

    @Query("UPDATE apps SET trackerScanAt = :at, trackerCount = :count WHERE packageName = :pkg")
    suspend fun updateTrackerScan(pkg: String, at: Long, count: Int)

    @Query("SELECT COUNT(*) FROM apps")
    fun observeCount(): Flow<Int>

    @Query("DELETE FROM apps")
    suspend fun clear()
}

@Dao
interface TrackerDao {
    @Query("SELECT * FROM app_trackers WHERE packageName = :pkg ORDER BY trackerName")
    fun observeForApp(pkg: String): Flow<List<AppTrackerEntity>>

    @Query("SELECT * FROM app_trackers")
    suspend fun getAll(): List<AppTrackerEntity>

    @Query("DELETE FROM app_trackers WHERE packageName = :pkg")
    suspend fun deleteForApp(pkg: String)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(rows: List<AppTrackerEntity>)

    @Transaction
    suspend fun replaceForApp(pkg: String, rows: List<AppTrackerEntity>) {
        deleteForApp(pkg)
        if (rows.isNotEmpty()) insertAll(rows)
    }

    @Query("DELETE FROM app_trackers")
    suspend fun clear()
}

@Dao
interface PermissionDao {
    @Query("SELECT * FROM permission_state")
    suspend fun getAllState(): List<PermissionStateEntity>

    @Upsert
    suspend fun upsertState(rows: List<PermissionStateEntity>)

    @Query("DELETE FROM permission_state WHERE packageName = :pkg")
    suspend fun deleteStateForApp(pkg: String)

    @Query("DELETE FROM permission_state WHERE packageName = :pkg AND permission IN (:perms)")
    suspend fun deleteState(pkg: String, perms: List<String>)

    @Insert
    suspend fun insertEvents(events: List<PermissionEventEntity>)

    @Query("SELECT * FROM permission_events WHERE packageName = :pkg ORDER BY at DESC")
    fun observeEventsForApp(pkg: String): Flow<List<PermissionEventEntity>>

    @Query("SELECT * FROM permission_events ORDER BY at DESC LIMIT :limit")
    suspend fun recentEvents(limit: Int): List<PermissionEventEntity>

    @Query("DELETE FROM permission_events WHERE at < :before")
    suspend fun pruneEvents(before: Long)

    @Query("DELETE FROM permission_state")
    suspend fun clearState()

    @Query("DELETE FROM permission_events")
    suspend fun clearEvents()
}

@Dao
interface ScanRunDao {
    @Insert
    suspend fun insert(run: ScanRunEntity): Long

    @Query("SELECT * FROM scan_runs WHERE id = :id")
    suspend fun get(id: Long): ScanRunEntity?

    @Upsert
    suspend fun upsert(run: ScanRunEntity)

    @Query("SELECT * FROM scan_runs ORDER BY startedAt DESC")
    fun observeAll(): Flow<List<ScanRunEntity>>

    @Query("SELECT * FROM scan_runs WHERE status = 'DONE' ORDER BY startedAt DESC LIMIT 1")
    fun observeLatestCompleted(): Flow<ScanRunEntity?>

    @Query("SELECT * FROM scan_runs WHERE status = 'DONE' ORDER BY startedAt DESC LIMIT 1")
    suspend fun latestCompleted(): ScanRunEntity?

    @Query("UPDATE scan_runs SET status = 'CANCELLED', finishedAt = :at WHERE status = 'RUNNING'")
    suspend fun cancelStale(at: Long)

    @Query("DELETE FROM scan_runs WHERE startedAt < :before AND status != 'RUNNING'")
    suspend fun prune(before: Long)

    @Query("SELECT * FROM scan_runs ORDER BY startedAt DESC")
    suspend fun getAll(): List<ScanRunEntity>

    @Query("DELETE FROM scan_runs")
    suspend fun clear()
}

@Dao
interface FindingDao {
    @Query("SELECT * FROM findings WHERE current = 1 ORDER BY timestamp DESC")
    fun observeCurrent(): Flow<List<FindingEntity>>

    @Query("SELECT * FROM findings WHERE current = 1")
    suspend fun getCurrent(): List<FindingEntity>

    @Query("SELECT * FROM findings WHERE current = 1 AND packageName = :pkg")
    fun observeCurrentForApp(pkg: String): Flow<List<FindingEntity>>

    @Query("SELECT * FROM findings WHERE id = :id")
    fun observe(id: Long): Flow<FindingEntity?>

    @Query("SELECT * FROM findings WHERE id = :id")
    suspend fun get(id: Long): FindingEntity?

    @Query("SELECT * FROM findings WHERE runId = :runId ORDER BY severity DESC")
    suspend fun forRun(runId: Long): List<FindingEntity>

    @Query("UPDATE findings SET current = 0 WHERE current = 1")
    suspend fun clearCurrent()

    @Insert
    suspend fun insertAll(rows: List<FindingEntity>): List<Long>

    /** Atomically retires the previous "current" set and installs the new one, so a crash never leaves Home with no findings. */
    @Transaction
    suspend fun replaceCurrent(rows: List<FindingEntity>) {
        clearCurrent()
        if (rows.isNotEmpty()) insertAll(rows)
    }

    @Insert
    suspend fun insert(row: FindingEntity): Long

    @Query("DELETE FROM findings WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("DELETE FROM findings WHERE current = 0 AND timestamp < :before")
    suspend fun prune(before: Long)

    @Query("DELETE FROM findings")
    suspend fun clear()
}

@Dao
interface ChangeEventDao {
    @Insert
    suspend fun insert(event: ChangeEventEntity): Long

    @Insert
    suspend fun insertAll(events: List<ChangeEventEntity>)

    @Query("SELECT * FROM change_events ORDER BY at DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<ChangeEventEntity>>

    @Query("SELECT * FROM change_events WHERE packageName = :pkg ORDER BY at DESC")
    fun observeForApp(pkg: String): Flow<List<ChangeEventEntity>>

    @Query("SELECT * FROM change_events ORDER BY at DESC")
    suspend fun getAll(): List<ChangeEventEntity>

    /** Events at or after [since], oldest first; used by the weekly digest. */
    @Query("SELECT * FROM change_events WHERE at >= :since ORDER BY at ASC")
    suspend fun since(since: Long): List<ChangeEventEntity>

    @Query("DELETE FROM change_events WHERE at < :before")
    suspend fun prune(before: Long)

    @Query("DELETE FROM change_events")
    suspend fun clear()
}

@Dao
interface SmishingDao {
    @Insert
    suspend fun insert(row: SmishingCheckEntity): Long

    @Query("SELECT * FROM smishing_checks ORDER BY at DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<SmishingCheckEntity>>

    @Query("SELECT * FROM smishing_checks ORDER BY at DESC")
    suspend fun getAll(): List<SmishingCheckEntity>

    @Query("DELETE FROM smishing_checks WHERE at < :before")
    suspend fun prune(before: Long)

    @Query("DELETE FROM smishing_checks")
    suspend fun clear()
}
