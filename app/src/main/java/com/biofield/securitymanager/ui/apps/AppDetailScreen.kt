package com.biofield.securitymanager.ui.apps

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppEntity
import com.biofield.securitymanager.data.db.AppTrackerEntity
import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.db.PermissionEventEntity
import com.biofield.securitymanager.data.db.TrackerDao
import com.biofield.securitymanager.data.db.PermissionDao
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.repo.AppInventoryRepository
import com.biofield.securitymanager.data.repo.Finding
import com.biofield.securitymanager.data.repo.FindingsRepository
import com.biofield.securitymanager.data.repo.ScanRepository
import com.biofield.securitymanager.engine.permissions.PermissionGroups
import com.biofield.securitymanager.ui.common.CheckTexts
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.AppIcon
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.components.FindingRow
import com.biofield.securitymanager.ui.components.KeyValueRow
import com.biofield.securitymanager.ui.components.SectionHeader
import com.biofield.securitymanager.ui.components.formatDate
import com.biofield.securitymanager.ui.components.formatDateTime
import com.biofield.securitymanager.ui.navigation.AppDetailRoute
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.util.Locale
import javax.inject.Inject

data class PermissionGroupRow(val name: String, val scope: String, val permissions: List<String>)

data class AppDetailUiState(
    val app: AppEntity? = null,
    val findings: List<Finding> = emptyList(),
    val ruleExplanations: List<String> = emptyList(),
    val dangerous: List<PermissionGroupRow> = emptyList(),
    val specialAccess: List<String> = emptyList(),
    val trackers: List<AppTrackerEntity> = emptyList(),
    val permissionEvents: List<PermissionEventEntity> = emptyList(),
    val changeEvents: List<ChangeEventEntity> = emptyList(),
    val scanningTrackers: Boolean = false,
    val loaded: Boolean = false,
)

@HiltViewModel
class AppDetailViewModel @Inject constructor(
    savedState: SavedStateHandle,
    inventory: AppInventoryRepository,
    findings: FindingsRepository,
    trackerDao: TrackerDao,
    permissionDao: PermissionDao,
    changeEventDao: ChangeEventDao,
    private val loader: BundledDatabaseLoader,
    private val scanRepository: ScanRepository,
    private val inventoryRepo: AppInventoryRepository,
) : ViewModel() {
    val packageName: String = savedState.toRoute<AppDetailRoute>().packageName
    private val scanning = MutableStateFlow(false)
    private val db = flow { emit(loader.get()) }

    val state: StateFlow<AppDetailUiState> = combine(
        inventory.observeApp(packageName), findings.observeCurrentForApp(packageName), trackerDao.observeForApp(packageName),
        permissionDao.observeEventsForApp(packageName), changeEventDao.observeForApp(packageName), scanning, db,
    ) { arr ->
        val app = arr[0] as AppEntity?
        @Suppress("UNCHECKED_CAST") val f = arr[1] as List<Finding>
        @Suppress("UNCHECKED_CAST") val t = arr[2] as List<AppTrackerEntity>
        @Suppress("UNCHECKED_CAST") val pe = arr[3] as List<PermissionEventEntity>
        @Suppress("UNCHECKED_CAST") val ce = arr[4] as List<ChangeEventEntity>
        val sc = arr[5] as Boolean
        val bundled = arr[6] as com.biofield.securitymanager.data.assets.BundledDatabase
        val lang = Locale.getDefault().language
        val groups = PermissionGroups(bundled.permissionExplanations)
        val dangerous = app?.let { a ->
            groups.dangerousOf(a.grantedSet).mapNotNull { (gid, perms) -> groups.group(gid)?.let { g -> PermissionGroupRow(g.name.get(lang), g.scope.get(lang), perms.map { it.substringAfterLast('.') }) } }
        }.orEmpty()
        val special = app?.let { a ->
            val sa = bundled.permissionExplanations.specialAccess.associateBy { it.id }
            listOfNotNull(
                if (a.requestsOverlay) sa["overlay"]?.name?.get(lang) else null,
                if (a.declaresAccessibilityService) sa["accessibility"]?.name?.get(lang) else null,
                if (a.declaresNotificationListener) sa["notification_listener"]?.name?.get(lang) else null,
                if (a.declaresDeviceAdmin) sa["device_admin"]?.name?.get(lang) else null,
                if (a.requestsInstallPackages) sa["install_unknown"]?.name?.get(lang) else null,
                if ("android.permission.PACKAGE_USAGE_STATS" in a.requestedSet) sa["usage_access"]?.name?.get(lang) else null,
            )
        }.orEmpty()
        val rules = app?.triageRuleIds?.split(',')?.filter { it.isNotBlank() }?.mapNotNull { rid -> bundled.scamRules.rules.firstOrNull { it.id == rid }?.explanation?.get(lang) }.orEmpty()
        AppDetailUiState(app, f, rules, dangerous, special, t, pe, ce, sc, loaded = true)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), AppDetailUiState())

    fun scanTrackers() {
        if (scanning.value) return
        viewModelScope.launch {
            scanning.value = true
            try {
                val app = inventoryRepo.getApp(packageName) ?: return@launch
                scanRepository.scanTrackers(app.copy(trackerScanAt = 0))
            } catch (_: Exception) {
            } finally {
                scanning.value = false
            }
        }
    }

    fun reanalyze() {
        viewModelScope.launch { runCatching { scanRepository.analyzeInstalledPackage(packageName) } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppDetailScreen(packageName: String, onBack: () -> Unit, onFinding: (Long) -> Unit, vm: AppDetailViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val colors = LocalStatusColors.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(s.app?.label ?: packageName, maxLines = 1) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        val app = s.app
        if (app == null) {
            if (s.loaded) EmptyState(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.app_missing_title), stringResource(R.string.app_missing_body), Modifier.padding(padding))
            return@Scaffold
        }
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = padding.calculateTopPadding() + 8.dp, bottom = padding.calculateBottomPadding() + 24.dp)) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    AppIcon(app.packageName, size = 56)
                    Spacer(Modifier.width(16.dp))
                    Column {
                        Text(app.label, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                        Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(onClick = { SettingsDeepLinks.openAppInfo(context, app.packageName) }, modifier = Modifier.weight(1f).sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.fix_open_app_settings)) }
                    if (!app.isSystem) Button(onClick = { SettingsDeepLinks.uninstall(context, app.packageName) }, modifier = Modifier.weight(1f).sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.fix_uninstall)) }
                }
            }
            // Triage verdict
            item {
                SectionHeader(stringResource(R.string.detail_verdict))
                val (bg, fg, label) = when (app.triageVerdict) {
                    "LIKELY_HARMFUL" -> Triple(colors.critical, colors.onCritical, stringResource(R.string.verdict_likely_harmful))
                    "SUSPICIOUS" -> Triple(colors.attention, colors.onAttention, stringResource(R.string.verdict_suspicious))
                    "REVIEW" -> Triple(colors.neutral, colors.onNeutral, stringResource(R.string.verdict_review))
                    else -> Triple(colors.good, colors.onGood, stringResource(R.string.verdict_none))
                }
                Card(colors = CardDefaults.cardColors(containerColor = bg, contentColor = fg)) {
                    Column(Modifier.padding(16.dp)) {
                        Text(label, style = MaterialTheme.typography.titleMedium)
                        if (s.ruleExplanations.isEmpty()) Text(stringResource(if (app.triageVerdict == "NONE") R.string.verdict_none_body else R.string.verdict_rules_body), style = MaterialTheme.typography.bodyMedium)
                        s.ruleExplanations.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp)) }
                        Text(stringResource(R.string.verdict_engine_note), style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(top = 8.dp))
                    }
                }
            }
            if (s.findings.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.detail_findings)) }
                items(s.findings, key = { it.id }) { FindingRow(it, onClick = { onFinding(it.id) }, Modifier.padding(bottom = 8.dp)) }
            }
            // Install info
            item {
                SectionHeader(stringResource(R.string.detail_install_info))
                KeyValueRow(stringResource(R.string.detail_source), stringResource(CheckTexts.installSourceLabel(app.installSource)) + (app.installerPackage?.let { "\n$it" } ?: ""))
                KeyValueRow(stringResource(R.string.detail_sideloaded), stringResource(if (app.sideloaded) R.string.yes else R.string.no))
                KeyValueRow(stringResource(R.string.detail_version), "${app.versionName ?: "?"} (${app.versionCode})")
                KeyValueRow(stringResource(R.string.detail_installed), formatDate(app.firstInstallTime))
                KeyValueRow(stringResource(R.string.detail_updated), formatDate(app.lastUpdateTime))
                KeyValueRow(stringResource(R.string.detail_target_sdk), app.targetSdk.toString())
                KeyValueRow(stringResource(R.string.detail_debuggable), stringResource(if (app.debuggable) R.string.yes else R.string.no))
                KeyValueRow(stringResource(R.string.detail_system_app), stringResource(if (app.isSystem) R.string.yes else R.string.no))
                KeyValueRow(stringResource(R.string.detail_signer), app.certSha256.split(',').firstOrNull()?.chunked(16)?.joinToString("\n") ?: "—")
            }
            // Dangerous permissions
            item {
                SectionHeader(stringResource(R.string.detail_dangerous_permissions))
                if (s.dangerous.isEmpty()) Text(stringResource(R.string.detail_no_dangerous), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            items(s.dangerous, key = { it.name }) { g ->
                Card(Modifier.fillMaxWidth().padding(bottom = 8.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                    Column(Modifier.padding(12.dp)) {
                        Text(g.name, style = MaterialTheme.typography.titleSmall)
                        Text(g.scope, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(g.permissions.joinToString(", "), style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(top = 4.dp))
                    }
                }
            }
            // Special access
            item {
                SectionHeader(stringResource(R.string.detail_special_access))
                if (s.specialAccess.isEmpty()) Text(stringResource(R.string.detail_no_special), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                else s.specialAccess.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
                Text(stringResource(R.string.detail_special_note), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            }
            // Trackers
            item {
                SectionHeader(stringResource(R.string.detail_trackers))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (app.trackerScanAt == 0L) stringResource(R.string.trackers_not_scanned) else stringResource(R.string.trackers_scanned_at, s.trackers.size, formatDateTime(app.trackerScanAt)),
                        style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f),
                    )
                    if (s.scanningTrackers) CircularProgressIndicator(Modifier.sizeIn(maxWidth = 24.dp, maxHeight = 24.dp), strokeWidth = 2.dp)
                    else OutlinedButton(onClick = { vm.scanTrackers() }, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.action_scan)) }
                }
            }
            items(s.trackers, key = { it.trackerId }) { t ->
                Column(Modifier.padding(vertical = 4.dp)) {
                    Text(t.trackerName, style = MaterialTheme.typography.bodyMedium)
                    Text(t.category + " · " + t.matchedPrefix, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            // History
            if (s.permissionEvents.isNotEmpty() || s.changeEvents.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.detail_history)) }
                items(s.changeEvents, key = { "c${it.id}" }) { e -> Text("${formatDateTime(e.at)} · ${e.kind.lowercase().replace('_', ' ')}" + (e.detail?.let { " · $it" } ?: ""), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 2.dp)) }
                items(s.permissionEvents, key = { "p${it.id}" }) { e -> Text("${formatDateTime(e.at)} · ${e.event.lowercase()} · ${e.permission.substringAfterLast('.')}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 2.dp)) }
            }
            item {
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = { vm.reanalyze() }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.card_verify_again)) }
            }
        }
    }
}
