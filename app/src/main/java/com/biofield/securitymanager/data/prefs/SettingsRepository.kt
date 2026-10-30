package com.biofield.securitymanager.data.prefs

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "settings")

enum class ThemeMode { SYSTEM, LIGHT, DARK }

data class Settings(
    val onboardingDone: Boolean = false,
    val scheduledScanEnabled: Boolean = true,
    val scheduledScanHour: Int = 3,
    val notificationsEnabled: Boolean = true,
    val dynamicColor: Boolean = true,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    /** "system", "en", or "hi" */
    val language: String = "system",
    val listenerOptIn: Boolean = false,
    val retentionDays: Int = 180,
    val lastScanAt: Long = 0,
    val lastSnapshotAt: Long = 0,
    val lastDbVersionSeen: String = "",
    /** Roadmap R1: one calm weekly summary of new findings and permission changes. On by default. */
    val weeklyDigestEnabled: Boolean = true,
    val lastDigestAt: Long = 0,
)

@Singleton
class SettingsRepository @Inject constructor(@ApplicationContext private val context: Context) {

    private object Keys {
        val onboardingDone = booleanPreferencesKey("onboarding_done")
        val scheduledScanEnabled = booleanPreferencesKey("scheduled_scan_enabled")
        val scheduledScanHour = intPreferencesKey("scheduled_scan_hour")
        val notificationsEnabled = booleanPreferencesKey("notifications_enabled")
        val dynamicColor = booleanPreferencesKey("dynamic_color")
        val themeMode = stringPreferencesKey("theme_mode")
        val language = stringPreferencesKey("language")
        val listenerOptIn = booleanPreferencesKey("listener_opt_in")
        val retentionDays = intPreferencesKey("retention_days")
        val lastScanAt = longPreferencesKey("last_scan_at")
        val lastSnapshotAt = longPreferencesKey("last_snapshot_at")
        val lastDbVersionSeen = stringPreferencesKey("last_db_version_seen")
        val weeklyDigestEnabled = booleanPreferencesKey("weekly_digest_enabled")
        val lastDigestAt = longPreferencesKey("last_digest_at")
    }

    val settings: Flow<Settings> = context.dataStore.data.map { p ->
        Settings(
            onboardingDone = p[Keys.onboardingDone] ?: false,
            scheduledScanEnabled = p[Keys.scheduledScanEnabled] ?: true,
            scheduledScanHour = p[Keys.scheduledScanHour] ?: 3,
            notificationsEnabled = p[Keys.notificationsEnabled] ?: true,
            dynamicColor = p[Keys.dynamicColor] ?: true,
            themeMode = p[Keys.themeMode]?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() } ?: ThemeMode.SYSTEM,
            language = p[Keys.language] ?: "system",
            listenerOptIn = p[Keys.listenerOptIn] ?: false,
            retentionDays = p[Keys.retentionDays] ?: 180,
            lastScanAt = p[Keys.lastScanAt] ?: 0,
            lastSnapshotAt = p[Keys.lastSnapshotAt] ?: 0,
            lastDbVersionSeen = p[Keys.lastDbVersionSeen] ?: "",
            weeklyDigestEnabled = p[Keys.weeklyDigestEnabled] ?: true,
            lastDigestAt = p[Keys.lastDigestAt] ?: 0,
        )
    }

    suspend fun current(): Settings = settings.first()

    suspend fun setOnboardingDone(v: Boolean) = context.dataStore.edit { it[Keys.onboardingDone] = v }
    suspend fun setScheduledScanEnabled(v: Boolean) = context.dataStore.edit { it[Keys.scheduledScanEnabled] = v }
    suspend fun setScheduledScanHour(v: Int) = context.dataStore.edit { it[Keys.scheduledScanHour] = v.coerceIn(0, 23) }
    suspend fun setNotificationsEnabled(v: Boolean) = context.dataStore.edit { it[Keys.notificationsEnabled] = v }
    suspend fun setDynamicColor(v: Boolean) = context.dataStore.edit { it[Keys.dynamicColor] = v }
    suspend fun setThemeMode(v: ThemeMode) = context.dataStore.edit { it[Keys.themeMode] = v.name }
    suspend fun setLanguage(v: String) = context.dataStore.edit { it[Keys.language] = v }
    suspend fun setListenerOptIn(v: Boolean) = context.dataStore.edit { it[Keys.listenerOptIn] = v }
    suspend fun setRetentionDays(v: Int) = context.dataStore.edit { it[Keys.retentionDays] = v.coerceIn(7, 3650) }
    suspend fun setLastScanAt(v: Long) = context.dataStore.edit { it[Keys.lastScanAt] = v }
    suspend fun setLastSnapshotAt(v: Long) = context.dataStore.edit { it[Keys.lastSnapshotAt] = v }
    suspend fun setLastDbVersionSeen(v: String) = context.dataStore.edit { it[Keys.lastDbVersionSeen] = v }
    suspend fun setWeeklyDigestEnabled(v: Boolean) = context.dataStore.edit { it[Keys.weeklyDigestEnabled] = v }
    suspend fun setLastDigestAt(v: Long) = context.dataStore.edit { it[Keys.lastDigestAt] = v }
    suspend fun clearAll() = context.dataStore.edit { it.clear() }
}
