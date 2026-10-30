package com.biofield.securitymanager.ui.permissions

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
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
import com.biofield.securitymanager.data.repo.AppInventoryRepository
import com.biofield.securitymanager.engine.permissions.PermissionGroups
import com.biofield.securitymanager.engine.permissions.UsageStatsReader
import com.biofield.securitymanager.ui.apps.Badge
import com.biofield.securitymanager.ui.common.CheckTexts
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.AppIcon
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.navigation.PermissionGroupRoute
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import java.util.Locale
import javax.inject.Inject

data class PermissionAppRow(val app: AppEntity, val permissions: List<String>, val unused: Boolean?)

data class PermissionGroupUiState(
    val name: String = "",
    val scope: String = "",
    val why: String = "",
    val apps: List<PermissionAppRow> = emptyList(),
    val usageAccess: Boolean = false,
    val loaded: Boolean = false,
)

@HiltViewModel
class PermissionGroupViewModel @Inject constructor(
    savedState: SavedStateHandle,
    inventory: AppInventoryRepository,
    loader: BundledDatabaseLoader,
    usage: UsageStatsReader,
) : ViewModel() {
    private val groupId = savedState.toRoute<PermissionGroupRoute>().groupId
    private val usageMap = flow { emit(usage.lastUsedMap()) }
    private val db = flow { emit(loader.get()) }

    val state: StateFlow<PermissionGroupUiState> = combine(inventory.observeApps(), usageMap, db) { apps, used, bundled ->
        val groups = PermissionGroups(bundled.permissionExplanations)
        val g = groups.group(groupId)
        val lang = Locale.getDefault().language
        val now = System.currentTimeMillis()
        val rows = if (g == null) emptyList() else apps.filter { !it.isSystem }.mapNotNull { a ->
            val granted = a.grantedSet.filter { it in g.permissions }
            if (granted.isEmpty()) null else PermissionAppRow(a, granted.map { it.substringAfterLast('.') }, used?.let { UsageStatsReader.isUnused(it[a.packageName], now) })
        }.sortedWith(compareByDescending<PermissionAppRow> { it.unused == true }.thenBy { it.app.label.lowercase(Locale.ROOT) })
        PermissionGroupUiState(g?.name?.get(lang) ?: groupId, g?.scope?.get(lang) ?: "", g?.whyItMatters?.get(lang) ?: "", rows, used != null, loaded = true)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), PermissionGroupUiState())
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PermissionGroupScreen(groupId: String, onBack: () -> Unit, onApp: (String) -> Unit, vm: PermissionGroupViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val colors = LocalStatusColors.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(s.name.ifBlank { groupId }) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = padding.calculateTopPadding() + 8.dp, bottom = padding.calculateBottomPadding() + 16.dp)) {
            item {
                Card(Modifier.fillMaxWidth().padding(bottom = 12.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
                    Column(Modifier.padding(16.dp)) {
                        Text(s.scope, style = MaterialTheme.typography.bodyLarge)
                        Text(s.why, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
                    }
                }
                if (!s.usageAccess) {
                    Row(Modifier.fillMaxWidth().padding(bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.usage_access_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                        TextButton(onClick = { SettingsDeepLinks.openUsageAccess(context) }, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.action_grant)) }
                    }
                }
            }
            if (s.loaded && s.apps.isEmpty()) item { EmptyState(Icons.Filled.Lock, stringResource(R.string.perm_empty_title), stringResource(R.string.perm_empty_body)) }
            items(s.apps, key = { it.app.packageName }) { row ->
                Card(Modifier.fillMaxWidth().padding(bottom = 8.dp).clickable { onApp(row.app.packageName) }, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                    Row(Modifier.padding(12.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                        AppIcon(row.app.packageName, size = 40)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(row.app.label, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(row.permissions.joinToString(", "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Row(Modifier.padding(top = 4.dp)) {
                                if (row.unused == true) Badge(stringResource(R.string.badge_unused_30), colors.attention, colors.onAttention)
                                else if (row.app.sideloaded) Badge(stringResource(R.string.badge_sideloaded), colors.neutral, colors.onNeutral)
                                else Badge(stringResource(CheckTexts.installSourceLabel(row.app.installSource)), colors.neutral, colors.onNeutral)
                            }
                        }
                        TextButton(onClick = { SettingsDeepLinks.openAppInfo(context, row.app.packageName) }, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.action_revoke)) }
                    }
                }
            }
        }
    }
}
