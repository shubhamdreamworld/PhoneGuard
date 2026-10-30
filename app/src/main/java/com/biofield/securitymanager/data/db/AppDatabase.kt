package com.biofield.securitymanager.data.db

import androidx.room.Database
import androidx.room.RoomDatabase

@Database(
    entities = [
        AppEntity::class,
        AppTrackerEntity::class,
        PermissionStateEntity::class,
        PermissionEventEntity::class,
        ScanRunEntity::class,
        FindingEntity::class,
        ChangeEventEntity::class,
        SmishingCheckEntity::class,
    ],
    // 2: adds AppEntity.iconHiddenAfterInstall / iconHiddenAt for post-install
    //    stealth detection. The inventory is a rebuildable cache, so the
    //    destructive migration in AppModule is acceptable — the first scan
    //    after upgrade simply re-establishes the baseline.
    // 3: adds AppEntity.certSha1 so the bundled stalkerware list (SHA-1 certificate fingerprints) can be matched.
    //    Same reasoning: destructive migration of a rebuildable cache.
    version = 3,
    exportSchema = true,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun appDao(): AppDao
    abstract fun trackerDao(): TrackerDao
    abstract fun permissionDao(): PermissionDao
    abstract fun scanRunDao(): ScanRunDao
    abstract fun findingDao(): FindingDao
    abstract fun changeEventDao(): ChangeEventDao
    abstract fun smishingDao(): SmishingDao
}
