package com.biofield.securitymanager.ui.apps

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.automirrored.filled.Sort
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.AppEntity
import com.biofield.securitymanager.data.repo.AppInventoryRepository
import com.biofield.securitymanager.engine.permissions.PermissionGroups
import com.biofield.securitymanager.engine.rules.TriageVerdict
import com.biofield.securitymanager.ui.common.CheckTexts
import com.biofield.securitymanager.ui.components.AppIcon
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import java.util.Locale
import javax.inject.Inject

enum class AppFilter { ALL, SIDELOADED, SPECIAL_ACCESS, DANGEROUS, RECENT, FLAGGED }
enum class AppSort { NAME, INSTALLED, RISK }

data class PermissionGroupSummary(val id: String, val name: String, val scope: String, val appCount: Int)

data class AppsUiState(
    val apps: List<AppEntity> = emptyList(),
    val groups: List<PermissionGroupSummary> = emptyList(),
    val filter: AppFilter = AppFilter.ALL,
    val sort: AppSort = AppSort.NAME,
    val query: String = "",
    val showSystem: Boolean = false,
    val total: Int = 0,
    val loaded: Boolean = false,
)

@HiltViewModel
class AppsViewModel @Inject constructor(inventory: AppInventoryRepository, loader: BundledDatabaseLoader) : ViewModel() {
    private val filter = MutableStateFlow(AppFilter.ALL)
    private val sort = MutableStateFlow(AppSort.NAME)
    private val query = MutableStateFlow("")
    private val showSystem = MutableStateFlow(false)
    private val db = flow { emit(loader.get()) }

    val state: StateFlow<AppsUiState> = combine(inventory.observeApps(), filter, sort, query, showSystem, db) { arr ->
        @Suppress("UNCHECKED_CAST")
        val apps = arr[0] as List<AppEntity>
        val f = arr[1] as AppFilter
        val so = arr[2] as AppSort
        val q = (arr[3] as String).trim().lowercase(Locale.ROOT)
        val sys = arr[4] as Boolean
        val bundled = arr[5] as com.biofield.securitymanager.data.assets.BundledDatabase
        val groups = PermissionGroups(bundled.permissionExplanations)
        val lang = Locale.getDefault().language
        val base = apps.filter { sys || !it.isSystem }
        val now = System.currentTimeMillis()
        val filtered = base.filter { a ->
            when (f) {
                AppFilter.ALL -> true
                AppFilter.SIDELOADED -> a.sideloaded
                AppFilter.SPECIAL_ACCESS -> a.declaresAccessibilityService || a.declaresNotificationListener || a.declaresDeviceAdmin || a.requestsOverlay || a.requestsInstallPackages
                AppFilter.DANGEROUS -> a.grantedSet.any { groups.isDangerous(it) }
                AppFilter.RECENT -> now - a.firstInstallTime < 7L * 24 * 60 * 60 * 1000
                AppFilter.FLAGGED -> a.triageVerdict != TriageVerdict.NONE.name
            }
        }.filter { q.isEmpty() || it.label.lowercase(Locale.ROOT).contains(q) || it.packageName.lowercase(Locale.ROOT).contains(q) }
        val sorted = when (so) {
            AppSort.NAME -> filtered.sortedBy { it.label.lowercase(Locale.ROOT) }
            AppSort.INSTALLED -> filtered.sortedByDescending { it.firstInstallTime }
            AppSort.RISK -> filtered.sortedWith(compareByDescending<AppEntity> { verdictRank(it.triageVerdict) }.thenByDescending { it.sideloaded }.thenBy { it.label.lowercase(Locale.ROOT) })
        }
        val groupSummaries = groups.groupIds.mapNotNull { gid ->
            val g = groups.group(gid) ?: return@mapNotNull null
            PermissionGroupSummary(gid, g.name.get(lang), g.scope.get(lang), base.count { a -> a.grantedSet.any { it in g.permissions } })
        }
        AppsUiState(sorted, groupSummaries, f, so, arr[3] as String, sys, base.size, loaded = true)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), AppsUiState())

    fun setFilter(f: AppFilter) { filter.value = f }
    fun setSort(s: AppSort) { sort.value = s }
    fun setQuery(q: String) { query.value = q }
    fun setShowSystem(v: Boolean) { showSystem.value = v }

    private fun verdictRank(v: String) = when (v) { "LIKELY_HARMFUL" -> 3; "SUSPICIOUS" -> 2; "REVIEW" -> 1; else -> 0 }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(onApp: (String) -> Unit, onPermissionGroup: (String) -> Unit, vm: AppsViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    var segment by rememberSaveable { mutableStateOf(0) }
    Scaffold(topBar = { CenterAlignedTopAppBar(title = { Text(stringResource(R.string.nav_apps)) }) }) { padding ->
        Column(Modifier.fillMaxSize().padding(top = padding.calculateTopPadding())) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                SegmentedButton(selected = segment == 0, onClick = { segment = 0 }, shape = SegmentedButtonDefaults.itemShape(0, 2)) { Text(stringResource(R.string.apps_segment_apps)) }
                SegmentedButton(selected = segment == 1, onClick = { segment = 1 }, shape = SegmentedButtonDefaults.itemShape(1, 2)) { Text(stringResource(R.string.apps_segment_permissions)) }
            }
            if (segment == 0) AppsList(s, vm, onApp, padding.calculateBottomPadding()) else PermissionGroupsList(s, onPermissionGroup, padding.calculateBottomPadding())
        }
    }
}

@Composable
private fun AppsList(s: AppsUiState, vm: AppsViewModel, onApp: (String) -> Unit, bottom: androidx.compose.ui.unit.Dp) {
    var sortMenu by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = s.query, onValueChange = vm::setQuery, modifier = Modifier.weight(1f), singleLine = true,
                placeholder = { Text(stringResource(R.string.apps_search_hint)) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = { if (s.query.isNotEmpty()) IconButton(onClick = { vm.setQuery("") }) { Icon(Icons.Filled.Clear, contentDescription = stringResource(R.string.action_clear)) } },
            )
            Spacer(Modifier.width(4.dp))
            IconButton(onClick = { sortMenu = true }, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.Sort, contentDescription = stringResource(R.string.apps_sort)) }
            DropdownMenu(expanded = sortMenu, onDismissRequest = { sortMenu = false }) {
                DropdownMenuItem(text = { Text(stringResource(R.string.sort_name)) }, onClick = { vm.setSort(AppSort.NAME); sortMenu = false })
                DropdownMenuItem(text = { Text(stringResource(R.string.sort_installed)) }, onClick = { vm.setSort(AppSort.INSTALLED); sortMenu = false })
                DropdownMenuItem(text = { Text(stringResource(R.string.sort_risk)) }, onClick = { vm.setSort(AppSort.RISK); sortMenu = false })
                DropdownMenuItem(text = { Text(stringResource(if (s.showSystem) R.string.hide_system_apps else R.string.show_system_apps)) }, onClick = { vm.setShowSystem(!s.showSystem); sortMenu = false })
            }
        }
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChipItem(AppFilter.ALL, s.filter, R.string.filter_all, vm)
            FilterChipItem(AppFilter.FLAGGED, s.filter, R.string.filter_flagged, vm)
            FilterChipItem(AppFilter.SIDELOADED, s.filter, R.string.filter_sideloaded, vm)
            FilterChipItem(AppFilter.SPECIAL_ACCESS, s.filter, R.string.filter_special_access, vm)
            FilterChipItem(AppFilter.DANGEROUS, s.filter, R.string.filter_dangerous, vm)
            FilterChipItem(AppFilter.RECENT, s.filter, R.string.filter_recent, vm)
        }
        if (s.loaded && s.apps.isEmpty()) {
            EmptyState(Icons.Filled.Apps, stringResource(R.string.apps_empty_title), stringResource(if (s.total == 0) R.string.apps_empty_no_scan else R.string.apps_empty_filter))
        } else {
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = bottom + 16.dp)) {
                items(s.apps, key = { it.packageName }) { app -> AppRow(app, onClick = { onApp(app.packageName) }) }
            }
        }
    }
}

@Composable
private fun FilterChipItem(f: AppFilter, current: AppFilter, label: Int, vm: AppsViewModel) {
    FilterChip(selected = f == current, onClick = { vm.setFilter(f) }, label = { Text(stringResource(label)) }, modifier = Modifier.sizeIn(minHeight = 40.dp))
}

@Composable
fun AppRow(app: AppEntity, onClick: () -> Unit) {
    val colors = LocalStatusColors.current
    Card(Modifier.fillMaxWidth().padding(bottom = 8.dp).clickable(onClick = onClick), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Row(Modifier.padding(12.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            AppIcon(app.packageName, size = 40)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(app.label, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(stringResource(CheckTexts.installSourceLabel(app.installSource)) + (app.versionName?.let { " · $it" } ?: ""), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Row(Modifier.padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    when (app.triageVerdict) {
                        "LIKELY_HARMFUL" -> Badge(stringResource(R.string.verdict_likely_harmful), colors.critical, colors.onCritical)
                        "SUSPICIOUS" -> Badge(stringResource(R.string.verdict_suspicious), colors.attention, colors.onAttention)
                        "REVIEW" -> Badge(stringResource(R.string.verdict_review), colors.neutral, colors.onNeutral)
                    }
                    if (app.sideloaded) Badge(stringResource(R.string.badge_sideloaded), colors.neutral, colors.onNeutral)
                    if (app.trackerCount > 0) Badge(stringResource(R.string.badge_trackers, app.trackerCount), colors.neutral, colors.onNeutral)
                }
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
        }
    }
}

@Composable
fun Badge(text: String, bg: androidx.compose.ui.graphics.Color, fg: androidx.compose.ui.graphics.Color) {
    androidx.compose.material3.Surface(color = bg, contentColor = fg, shape = MaterialTheme.shapes.small) {
        Text(text, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
    }
}

@Composable
private fun PermissionGroupsList(s: AppsUiState, onGroup: (String) -> Unit, bottom: androidx.compose.ui.unit.Dp) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = bottom + 16.dp)) {
        item { Text(stringResource(R.string.permissions_intro), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp)) }
        items(s.groups, key = { it.id }) { g ->
            Card(Modifier.fillMaxWidth().padding(bottom = 8.dp).clickable { onGroup(g.id) }, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                Row(Modifier.padding(16.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(g.name, style = MaterialTheme.typography.titleMedium)
                        Text(g.scope, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        AssistChip(onClick = { onGroup(g.id) }, label = { Text(stringResource(R.string.apps_with_access, g.appCount)) })
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
                }
            }
        }
    }
}
