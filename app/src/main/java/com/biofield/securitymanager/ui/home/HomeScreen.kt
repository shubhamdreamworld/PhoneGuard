package com.biofield.securitymanager.ui.home

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.automirrored.filled.Message
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.db.ScanRunEntity
import com.biofield.securitymanager.data.repo.Finding
import com.biofield.securitymanager.data.repo.FindingsRepository
import com.biofield.securitymanager.data.repo.ScanState
import com.biofield.securitymanager.data.repo.ScanStateHolder
import com.biofield.securitymanager.data.repo.ScanStep
import com.biofield.securitymanager.engine.aggregate.StatusAggregator
import com.biofield.securitymanager.engine.aggregate.StatusCounts
import com.biofield.securitymanager.model.HomeStatus
import com.biofield.securitymanager.service.ScanService
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.DatabaseVersionLine
import com.biofield.securitymanager.ui.components.FindingRow
import com.biofield.securitymanager.ui.components.ScanProgressBar
import com.biofield.securitymanager.ui.components.SectionHeader
import com.biofield.securitymanager.ui.components.StatusHero
import com.biofield.securitymanager.ui.components.TrustBanner
import com.biofield.securitymanager.ui.components.formatDateTime
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

data class DbInfo(val version: String, val builtAt: String, val ageDays: Long?, val seed: Boolean)

data class HomeUiState(
    val status: HomeStatus = HomeStatus.UNKNOWN,
    val counts: StatusCounts = StatusCounts(0, 0, 0, 0),
    val top: List<Finding> = emptyList(),
    val lastRun: ScanRunEntity? = null,
    val scan: ScanState = ScanState.Idle,
    val db: DbInfo? = null,
    val loaded: Boolean = false,
)

@HiltViewModel
class HomeViewModel @Inject constructor(
    findings: FindingsRepository,
    scanStateHolder: ScanStateHolder,
    loader: BundledDatabaseLoader,
) : ViewModel() {
    private val dbInfo = flow {
        val m = loader.get()
        emit(DbInfo(m.manifest.version, m.manifest.builtAt, BundledDatabaseLoader.ageDays(m.manifest.builtAt), m.signatures.seed))
    }

    val state: StateFlow<HomeUiState> = combine(findings.observeCurrent(), findings.observeLatestRun(), scanStateHolder.state, dbInfo) { list, run, scan, db ->
        val results = list.map { it.result }
        HomeUiState(
            status = if (run == null) HomeStatus.UNKNOWN else StatusAggregator.homeStatus(results),
            counts = StatusAggregator.counts(results),
            top = StatusAggregator.topFindings(results).mapNotNull { r -> list.firstOrNull { it.result === r } },
            lastRun = run,
            scan = scan,
            db = db,
            loaded = true,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HomeUiState())
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(onFinding: (Long) -> Unit, onAllFindings: () -> Unit, onSmishing: () -> Unit, vm: HomeViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ScanService.start(context) }
    val startScan = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
        ) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) else ScanService.start(context)
    }
    val running = s.scan is ScanState.Running

    Scaffold(
        topBar = { CenterAlignedTopAppBar(title = { Text(stringResource(R.string.app_name)) }) },
        bottomBar = {
            Surface(tonalElevation = 2.dp) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(onClick = onSmishing, modifier = Modifier.weight(1f).sizeIn(minHeight = 52.dp)) {
                        Icon(Icons.AutoMirrored.Filled.Message, contentDescription = null); Spacer(Modifier.width(8.dp)); Text(stringResource(R.string.home_check_message))
                    }
                    if (running) {
                        Button(onClick = { ScanService.cancel(context) }, modifier = Modifier.weight(1f).sizeIn(minHeight = 52.dp)) {
                            Icon(Icons.Filled.Stop, contentDescription = null); Spacer(Modifier.width(8.dp)); Text(stringResource(R.string.action_cancel))
                        }
                    } else {
                        Button(onClick = startScan, modifier = Modifier.weight(1f).sizeIn(minHeight = 52.dp)) {
                            Icon(Icons.Filled.Search, contentDescription = null); Spacer(Modifier.width(8.dp)); Text(stringResource(R.string.home_scan_now))
                        }
                    }
                }
            }
        },
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = padding.calculateTopPadding(), bottom = padding.calculateBottomPadding() + 16.dp)) {
            item {
                val subtitle = when {
                    s.lastRun == null -> stringResource(R.string.home_never_scanned)
                    else -> stringResource(R.string.home_summary, s.counts.attention, s.counts.pass, s.counts.unavailable)
                }
                StatusHero(s.status, subtitle)
            }
            item {
                val scan = s.scan
                if (scan is ScanState.Running) {
                    Card(Modifier.padding(top = 12.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                        ScanProgressBar(stepLabel(scan.step), scan.done, scan.total, scan.currentLabel, Modifier.padding(16.dp))
                    }
                } else if (scan is ScanState.Failed) {
                    Text(stringResource(R.string.scan_failed, scan.message), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp))
                }
            }
            item {
                Column(Modifier.padding(top = 10.dp)) {
                    s.lastRun?.let { Text(stringResource(R.string.home_last_scan, formatDateTime(it.finishedAt ?: it.startedAt), it.appsScanned), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    s.db?.let { DatabaseVersionLine(it.version, it.builtAt, it.ageDays, it.seed, Modifier.padding(top = 4.dp)) }
                }
            }
            if (s.top.isNotEmpty()) {
                item {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        SectionHeader(stringResource(R.string.home_top_findings))
                        TextButton(onClick = onAllFindings, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.home_see_all, s.counts.attention)) }
                    }
                }
                items(s.top, key = { it.id }) { f -> FindingRow(f, onClick = { onFinding(f.id) }, modifier = Modifier.padding(bottom = 8.dp)) }
            } else if (s.lastRun != null && !running) {
                item {
                    Card(Modifier.padding(top = 16.dp).fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                        Column(Modifier.padding(16.dp)) {
                            Text(stringResource(R.string.home_all_clear_title), style = MaterialTheme.typography.titleMedium)
                            Text(pluralStringResource(R.plurals.home_all_clear_body, s.lastRun?.appsScanned ?: 0, s.lastRun?.appsScanned ?: 0, s.db?.version ?: ""), style = MaterialTheme.typography.bodyMedium)
                            TextButton(onClick = onAllFindings, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.home_view_all_checks)) }
                        }
                    }
                }
            } else if (s.lastRun == null && !running) {
                item {
                    Card(Modifier.padding(top = 16.dp).fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                        Column(Modifier.padding(16.dp)) {
                            Text(stringResource(R.string.home_first_scan_title), style = MaterialTheme.typography.titleMedium)
                            Spacer(Modifier.height(4.dp))
                            Text(stringResource(R.string.home_first_scan_body), style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
            item { Spacer(Modifier.height(16.dp)); TrustBanner(onVerify = { SettingsDeepLinks.openOwnAppInfo(context) }) }
        }
    }
}

@Composable
fun stepLabel(step: ScanStep): String = when (step) {
    ScanStep.DEVICE_CHECKS -> stringResource(R.string.scan_step_device)
    ScanStep.INVENTORY -> stringResource(R.string.scan_step_inventory)
    ScanStep.APP_ANALYSIS -> stringResource(R.string.scan_step_apps)
    ScanStep.TRACKERS -> stringResource(R.string.scan_step_trackers)
    ScanStep.SAVING -> stringResource(R.string.scan_step_saving)
}
