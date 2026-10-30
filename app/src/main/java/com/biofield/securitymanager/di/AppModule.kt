package com.biofield.securitymanager.di

import android.content.Context
import androidx.room.Room
import com.biofield.securitymanager.data.db.AppDatabase
import com.biofield.securitymanager.engine.rules.RuleBasedTriageModel
import com.biofield.securitymanager.engine.rules.TriageModel
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.serialization.json.Json
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides
    @Singleton
    fun database(@ApplicationContext ctx: Context): AppDatabase =
        Room.databaseBuilder(ctx, AppDatabase::class.java, "phoneguard.db")
            .fallbackToDestructiveMigration(dropAllTables = true)
            .build()

    @Provides fun appDao(db: AppDatabase) = db.appDao()
    @Provides fun trackerDao(db: AppDatabase) = db.trackerDao()
    @Provides fun permissionDao(db: AppDatabase) = db.permissionDao()
    @Provides fun scanRunDao(db: AppDatabase) = db.scanRunDao()
    @Provides fun findingDao(db: AppDatabase) = db.findingDao()
    @Provides fun changeEventDao(db: AppDatabase) = db.changeEventDao()
    @Provides fun smishingDao(db: AppDatabase) = db.smishingDao()

    @Provides
    @Singleton
    fun json(): Json = Json { ignoreUnknownKeys = true; encodeDefaults = true; prettyPrint = false }
}

@Module
@InstallIn(SingletonComponent::class)
abstract class EngineModule {
    /** The LiteRT model slot: swap this binding for an ML-backed implementation in a future release. */
    @Binds
    @Singleton
    abstract fun triageModel(impl: RuleBasedTriageModel): TriageModel
}
