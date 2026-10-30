package com.biofield.securitymanager.ui.settings

import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.os.LocaleListCompat
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.BuildConfig
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.prefs.Settings
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.data.prefs.ThemeMode
import com.biofield.securitymanager.data.repo.ExportRepository
import com.biofield.securitymanager.engine.permissions.UsageStatsReader
import com.biofield.securitymanager.service.SmsNotificationListenerService
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.SectionHeader
import com.biofield.securitymanager.work.WorkScheduler
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class SettingsUiState(val settings: Settings? = null, val dbVersion: String = "", val dbBuilt: String = "", val dbAge: Long? = null)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val repo: SettingsRepository,
    private val scheduler: WorkScheduler,
    private val export: ExportRepository,
    loader: BundledDatabaseLoader,
    val usage: UsageStatsReader,
) : ViewModel() {
    private val db = flow { emit(loader.get().manifest) }
    val state: StateFlow<SettingsUiState> = combine(repo.settings, db) { s, m -> SettingsUiState(s, m.version, m.builtAt, BundledDatabaseLoader.ageDays(m.builtAt)) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SettingsUiState())

    fun setScheduled(enabled: Boolean) = viewModelScope.launch { repo.setScheduledScanEnabled(enabled); scheduler.rescheduleScan(enabled, repo.current().scheduledScanHour) }
    fun setScanHour(h: Int) = viewModelScope.launch { repo.setScheduledScanHour(h); if (repo.current().scheduledScanEnabled) scheduler.rescheduleScan(true, h) }
    fun setNotifications(v: Boolean) = viewModelScope.launch { repo.setNotificationsEnabled(v) }
    fun setWeeklyDigest(v: Boolean) = viewModelScope.launch { repo.setWeeklyDigestEnabled(v); scheduler.rescheduleDigest(v) }
    fun setDynamic(v: Boolean) = viewModelScope.launch { repo.setDynamicColor(v) }
    fun setTheme(m: ThemeMode) = viewModelScope.launch { repo.setThemeMode(m) }
    fun setListenerOptIn(v: Boolean) = viewModelScope.launch { repo.setListenerOptIn(v) }
    fun setRetention(days: Int) = viewModelScope.launch { repo.setRetentionDays(days) }
    fun setLanguage(tag: String) = viewModelScope.launch {
        repo.setLanguage(tag)
        AppCompatDelegate.setApplicationLocales(if (tag == "system") LocaleListCompat.getEmptyLocaleList() else LocaleListCompat.forLanguageTags(tag))
    }
    fun deleteAll() = viewModelScope.launch { export.deleteAllLocalData() }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(onPrivacy: () -> Unit, onDatabase: () -> Unit, onLicences: () -> Unit, onListenerDisclosure: () -> Unit, vm: SettingsViewModel = hiltViewModel()) {
    val ui by vm.state.collectAsStateWithLifecycle()
    val s = ui.settings ?: return
    val context = LocalContext.current
    var confirmDelete by remember { mutableStateOf(false) }
    Scaffold(topBar = { CenterAlignedTopAppBar(title = { Text(stringResource(R.string.nav_settings)) }) }) { padding ->
        Column(Modifier.fillMaxSize().padding(top = padding.calculateTopPadding()).verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = padding.calculateBottomPadding() + 24.dp)) {
            SectionHeader(stringResource(R.string.settings_scan))
            SwitchRow(stringResource(R.string.settings_scheduled_scan), stringResource(R.string.settings_scheduled_scan_body), s.scheduledScanEnabled) { vm.setScheduled(it) }
            if (s.scheduledScanEnabled) {
                Text(stringResource(R.string.settings_scan_time, "%02d:00".format(s.scheduledScanHour)), style = MaterialTheme.typography.bodyMedium)
                Slider(value = s.scheduledScanHour.toFloat(), onValueChange = { vm.setScanHour(it.toInt()) }, valueRange = 0f..23f, steps = 22, modifier = Modifier.fillMaxWidth())
            }
            SwitchRow(stringResource(R.string.settings_notifications), stringResource(R.string.settings_notifications_body), s.notificationsEnabled) { vm.setNotifications(it) }
            SwitchRow(stringResource(R.string.settings_weekly_digest), stringResource(R.string.settings_weekly_digest_body), s.weeklyDigestEnabled) { vm.setWeeklyDigest(it) }
            NavRow(stringResource(R.string.settings_system_notifications), null) { SettingsDeepLinks.openAppNotificationSettings(context) }

            SectionHeader(stringResource(R.string.settings_protection))
            val listenerEnabled = SmsNotificationListenerService.isEnabled(context)
            SwitchRow(stringResource(R.string.settings_listener), stringResource(if (listenerEnabled) R.string.settings_listener_body_on else R.string.settings_listener_body_off), s.listenerOptIn && listenerEnabled) { on ->
                if (on) onListenerDisclosure() else vm.setListenerOptIn(false)
            }
            NavRow(stringResource(R.string.settings_usage_access), stringResource(if (vm.usage.hasUsageAccess()) R.string.settings_usage_granted else R.string.settings_usage_not_granted)) { SettingsDeepLinks.openUsageAccess(context) }

            SectionHeader(stringResource(R.string.settings_appearance))
            Text(stringResource(R.string.settings_theme), style = MaterialTheme.typography.bodyLarge)
            Row(Modifier.padding(vertical = 4.dp)) {
                ThemeMode.entries.forEach { m ->
                    FilterChip(selected = s.themeMode == m, onClick = { vm.setTheme(m) }, label = { Text(stringResource(when (m) { ThemeMode.SYSTEM -> R.string.theme_system; ThemeMode.LIGHT -> R.string.theme_light; ThemeMode.DARK -> R.string.theme_dark })) }, modifier = Modifier.padding(end = 8.dp).sizeIn(minHeight = 40.dp))
                }
            }
            SwitchRow(stringResource(R.string.settings_dynamic_color), stringResource(R.string.settings_dynamic_color_body), s.dynamicColor) { vm.setDynamic(it) }
            Text(stringResource(R.string.settings_language), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
            Row(Modifier.padding(vertical = 4.dp)) {
                listOf("system" to R.string.lang_system, "en" to R.string.lang_en, "hi" to R.string.lang_hi).forEach { (tag, label) ->
                    FilterChip(selected = s.language == tag, onClick = { vm.setLanguage(tag) }, label = { Text(stringResource(label)) }, modifier = Modifier.padding(end = 8.dp).sizeIn(minHeight = 40.dp))
                }
            }

            SectionHeader(stringResource(R.string.settings_data))
            NavRow(stringResource(R.string.settings_database), stringResource(R.string.settings_database_body, ui.dbVersion, ui.dbBuilt, ui.dbAge ?: -1)) { onDatabase() }
            Text(stringResource(R.string.settings_retention, s.retentionDays), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 8.dp))
            Slider(value = s.retentionDays.toFloat(), onValueChange = { vm.setRetention(it.toInt()) }, valueRange = 30f..365f, steps = 10, modifier = Modifier.fillMaxWidth())
            NavRow(stringResource(R.string.settings_privacy), stringResource(R.string.settings_privacy_body)) { onPrivacy() }
            NavRow(stringResource(R.string.settings_verify_no_internet), stringResource(R.string.settings_verify_no_internet_body)) { SettingsDeepLinks.openOwnAppInfo(context) }
            NavRow(stringResource(R.string.settings_delete_all), stringResource(R.string.settings_delete_all_body)) { confirmDelete = true }

            SectionHeader(stringResource(R.string.settings_about))
            Text(stringResource(R.string.settings_version, BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.settings_about_body), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            NavRow(stringResource(R.string.settings_licences), null) { onLicences() }
            NavRow(stringResource(R.string.settings_report_problem), stringResource(R.string.settings_report_problem_body)) { SettingsDeepLinks.dial(context, "1930") }
        }
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(stringResource(R.string.settings_delete_all)) },
            text = { Text(stringResource(R.string.settings_delete_confirm)) },
            confirmButton = { TextButton(onClick = { vm.deleteAll(); confirmDelete = false }) { Text(stringResource(R.string.action_delete)) } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text(stringResource(R.string.action_cancel)) } },
        )
    }
}

@Composable
fun SwitchRow(title: String, body: String?, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(vertical = 10.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (body != null) Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
fun NavRow(title: String, body: String?, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (body != null) Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
    }
    Spacer(Modifier.height(2.dp))
}
