package com.biofield.securitymanager.ui.scan

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.repo.Finding
import com.biofield.securitymanager.data.repo.FindingsRepository
import com.biofield.securitymanager.data.repo.ScanState
import com.biofield.securitymanager.data.repo.ScanStateHolder
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.Severity
import com.biofield.securitymanager.service.ScanService
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.components.FindingRow
import com.biofield.securitymanager.ui.components.ScanProgressBar
import com.biofield.securitymanager.ui.components.SectionHeader
import com.biofield.securitymanager.ui.home.stepLabel
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

data class ScanResultsUiState(
    val attention: List<Finding> = emptyList(),
    val unavailable: List<Finding> = emptyList(),
    val pass: List<Finding> = emptyList(),
    val scan: ScanState = ScanState.Idle,
    val loaded: Boolean = false,
)

@HiltViewModel
class ScanResultsViewModel @Inject constructor(findings: FindingsRepository, scanStateHolder: ScanStateHolder) : ViewModel() {
    val state: StateFlow<ScanResultsUiState> = combine(findings.observeCurrent(), scanStateHolder.state) { list, scan ->
        ScanResultsUiState(
            attention = list.filter { it.result.status == CheckStatus.ATTENTION && it.result.severity >= Severity.LOW }
                .sortedWith(compareByDescending<Finding> { it.result.severity.ordinal }.thenByDescending { it.result.confidence ?: 0.5f }.thenBy { it.result.subject ?: "" }),
            unavailable = list.filter { it.result.status == CheckStatus.UNAVAILABLE || it.result.status == CheckStatus.ERROR },
            pass = list.filter { it.result.status == CheckStatus.PASS || it.result.status == CheckStatus.SUPPORTED },
            scan = scan,
            loaded = true,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), ScanResultsUiState())
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanResultsScreen(onBack: () -> Unit, onFinding: (Long) -> Unit, vm: ScanResultsViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.scan_results_title)) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        val scan = s.scan
        val empty = s.attention.isEmpty() && s.unavailable.isEmpty() && s.pass.isEmpty()
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = padding.calculateTopPadding(), bottom = padding.calculateBottomPadding() + 16.dp)) {
            if (scan is ScanState.Running) {
                item {
                    Card(Modifier.padding(bottom = 8.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                        ScanProgressBar(stepLabel(scan.step), scan.done, scan.total, scan.currentLabel, Modifier.padding(16.dp))
                    }
                }
            }
            if (empty && s.loaded && scan !is ScanState.Running) {
                item {
                    EmptyState(Icons.Filled.Search, stringResource(R.string.results_empty_title), stringResource(R.string.results_empty_body)) {
                        Button(onClick = { ScanService.start(context) }, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.home_scan_now)) }
                    }
                }
            }
            if (s.attention.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.results_needs_attention, s.attention.size)) }
                items(s.attention, key = { it.id }) { FindingRow(it, onClick = { onFinding(it.id) }, Modifier.padding(bottom = 8.dp)) }
            }
            if (s.unavailable.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.results_unavailable, s.unavailable.size)) }
                item { Text(stringResource(R.string.results_unavailable_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 8.dp)) }
                items(s.unavailable, key = { it.id }) { FindingRow(it, onClick = { onFinding(it.id) }, Modifier.padding(bottom = 8.dp)) }
            }
            if (s.pass.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.results_passed, s.pass.size)) }
                items(s.pass, key = { it.id }) { FindingRow(it, onClick = { onFinding(it.id) }, Modifier.padding(bottom = 8.dp)) }
            }
        }
    }
}
