package com.biofield.securitymanager.ui.history

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircle
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.automirrored.filled.Message
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Update
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TextButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.db.ChangeEventDao
import com.biofield.securitymanager.data.db.ChangeEventEntity
import com.biofield.securitymanager.data.db.ScanRunEntity
import com.biofield.securitymanager.data.db.SmishingCheckEntity
import com.biofield.securitymanager.data.repo.ChangeKinds
import com.biofield.securitymanager.data.repo.ExportRepository
import com.biofield.securitymanager.data.repo.ImportPreview
import com.biofield.securitymanager.data.repo.FindingsRepository
import com.biofield.securitymanager.data.repo.SmishingRepository
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.components.formatDateTime
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.inject.Inject

data class HistoryUiState(
    val runs: List<ScanRunEntity> = emptyList(),
    val changes: List<ChangeEventEntity> = emptyList(),
    val checks: List<SmishingCheckEntity> = emptyList(),
    val exportMessage: String? = null,
    val loaded: Boolean = false,
    /** Pending import, if a file has been picked: null means nothing pending; the UI shows the matching dialog. */
    val importStep: ImportStep? = null,
)

sealed interface ImportStep {
    data class Passphrase(val uri: Uri, val wrong: Boolean) : ImportStep
    data class Preview(val preview: ImportPreview.Ready) : ImportStep
    data object Invalid : ImportStep
    data object Empty : ImportStep
}

@HiltViewModel
class HistoryViewModel @Inject constructor(
    findings: FindingsRepository,
    changeEventDao: ChangeEventDao,
    smishing: SmishingRepository,
    private val export: ExportRepository,
) : ViewModel() {
    private val exportMessage = MutableStateFlow<String?>(null)
    private val importStep = MutableStateFlow<ImportStep?>(null)
    val state: StateFlow<HistoryUiState> = combine(findings.observeRuns(), changeEventDao.observeRecent(500), smishing.observeRecent(100), exportMessage, importStep) { r, c, s, m, i ->
        HistoryUiState(r, c, s, m, loaded = true, importStep = i)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HistoryUiState())

    /** Encrypted when [passphrase] is non-blank (the default once the user types one), plain JSON otherwise. */
    fun exportTo(uri: Uri, passphrase: String?) = viewModelScope.launch {
        val encrypted = !passphrase.isNullOrBlank()
        val ok = export.writeTo(uri, passphrase?.takeIf { encrypted }?.toCharArray()).isSuccess
        exportMessage.value = if (!ok) "error" else if (encrypted) "ok_encrypted" else "ok"
    }
    fun consumeMessage() { exportMessage.value = null }

    fun startImport(uri: Uri, passphrase: String? = null) = viewModelScope.launch {
        importStep.value = when (val p = export.preview(uri, passphrase?.toCharArray())) {
            is ImportPreview.NeedsPassphrase -> ImportStep.Passphrase(uri, p.wrongPassphrase)
            is ImportPreview.Invalid -> ImportStep.Invalid
            is ImportPreview.Ready -> if (p.parsed.isEmpty) ImportStep.Empty else ImportStep.Preview(p)
        }
    }
    fun confirmImport() = viewModelScope.launch {
        val step = importStep.value as? ImportStep.Preview ?: return@launch
        importStep.value = null
        val result = runCatching { export.import(step.preview.parsed) }.getOrNull()
        exportMessage.value = if (result != null) "imported:" + result.total else "error"
    }
    fun cancelImport() { importStep.value = null }

    fun suggestedFileName(encrypted: Boolean): String =
        "phoneguard-history-" + SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date()) + if (encrypted) ".pgenc" else ".json"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen(onApp: (String) -> Unit, vm: HistoryViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val snackbar = remember { SnackbarHostState() }
    var showExportDialog by rememberSaveable { mutableStateOf(false) }
    var exportPassphrase by rememberSaveable { mutableStateOf("") }
    val plainLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri -> if (uri != null) vm.exportTo(uri, null) }
    val encryptedLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) vm.exportTo(uri, exportPassphrase)
        exportPassphrase = ""
    }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) vm.startImport(uri) }
    val okMsg = stringResource(R.string.export_ok)
    val okEncMsg = stringResource(R.string.export_ok_encrypted)
    val errMsg = stringResource(R.string.export_error)
    val importedFmt = stringResource(R.string.import_done)
    LaunchedEffect(s.exportMessage) {
        val m = s.exportMessage
        when {
            m == "ok" -> snackbar.showSnackbar(okMsg)
            m == "ok_encrypted" -> snackbar.showSnackbar(okEncMsg)
            m == "error" -> snackbar.showSnackbar(errMsg)
            m != null && m.startsWith("imported:") -> snackbar.showSnackbar(importedFmt.format(m.substringAfter(":").toIntOrNull() ?: 0))
        }
        if (m != null) vm.consumeMessage()
    }
    if (showExportDialog) {
        ExportDialog(
            passphrase = exportPassphrase,
            onPassphrase = { exportPassphrase = it },
            onDismiss = { showExportDialog = false },
            onEncrypted = { showExportDialog = false; encryptedLauncher.launch(vm.suggestedFileName(encrypted = true)) },
            onPlain = { showExportDialog = false; exportPassphrase = ""; plainLauncher.launch(vm.suggestedFileName(encrypted = false)) },
        )
    }
    s.importStep?.let { step -> ImportDialogs(step, vm) }
    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.nav_history)) },
                actions = {
                    IconButton(onClick = { importLauncher.launch(arrayOf("application/json", "application/octet-stream", "*/*")) }, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.Filled.FileDownload, contentDescription = stringResource(R.string.action_import)) }
                    IconButton(onClick = { showExportDialog = true }, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.Filled.Share, contentDescription = stringResource(R.string.action_export)) }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(top = padding.calculateTopPadding())) {
            PrimaryTabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text(stringResource(R.string.history_tab_scans)) }, modifier = Modifier.sizeIn(minHeight = 48.dp))
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text(stringResource(R.string.history_tab_changes)) }, modifier = Modifier.sizeIn(minHeight = 48.dp))
                Tab(selected = tab == 2, onClick = { tab = 2 }, text = { Text(stringResource(R.string.history_tab_messages)) }, modifier = Modifier.sizeIn(minHeight = 48.dp))
            }
            val bottom = padding.calculateBottomPadding() + 16.dp
            when (tab) {
                0 -> if (s.loaded && s.runs.isEmpty()) EmptyState(Icons.Filled.History, stringResource(R.string.history_empty_scans), stringResource(R.string.history_empty_scans_body))
                else LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp, 12.dp, 16.dp, bottom)) {
                    items(s.runs, key = { it.id }) { r -> ScanRunRow(r) }
                }
                1 -> if (s.loaded && s.changes.isEmpty()) EmptyState(Icons.Filled.History, stringResource(R.string.history_empty_changes), stringResource(R.string.history_empty_changes_body))
                else LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp, 12.dp, 16.dp, bottom)) {
                    items(s.changes, key = { it.id }) { e -> ChangeEventRow(e, onClick = { e.packageName?.let(onApp) }) }
                }
                else -> if (s.loaded && s.checks.isEmpty()) EmptyState(Icons.AutoMirrored.Filled.Message, stringResource(R.string.history_empty_messages), stringResource(R.string.history_empty_messages_body))
                else LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp, 12.dp, 16.dp, bottom)) {
                    items(s.checks, key = { it.id }) { c -> SmishingCheckRow(c) }
                }
            }
        }
    }
}

@Composable
private fun ScanRunRow(r: ScanRunEntity) {
    val colors = LocalStatusColors.current
    Card(Modifier.fillMaxWidth().padding(bottom = 8.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            val (icon, tint) = when (r.status) {
                "DONE" -> if (r.criticalCount > 0) Icons.Filled.Warning to colors.onCritical else Icons.Filled.CheckCircle to colors.onGood
                "RUNNING" -> Icons.Filled.Search to MaterialTheme.colorScheme.primary
                else -> Icons.Filled.Warning to MaterialTheme.colorScheme.onSurfaceVariant
            }
            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(28.dp))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(formatDateTime(r.startedAt) + " · " + triggerLabel(r.trigger), style = MaterialTheme.typography.titleSmall)
                Text(
                    when (r.status) {
                        "DONE" -> stringResource(R.string.run_summary, r.appsScanned, r.attentionCount, r.passCount, r.unavailableCount)
                        "CANCELLED" -> stringResource(R.string.run_cancelled)
                        "FAILED" -> stringResource(R.string.run_failed)
                        else -> stringResource(R.string.run_running)
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
                if (r.status == "DONE") Text(stringResource(R.string.run_diff, r.newFindings, r.resolvedFindings) + " · DB " + r.dbVersion, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun triggerLabel(t: String) = stringResource(when (t) { "SCHEDULED" -> R.string.trigger_scheduled; "ON_INSTALL" -> R.string.trigger_on_install; else -> R.string.trigger_manual })

@Composable
private fun ChangeEventRow(e: ChangeEventEntity, onClick: () -> Unit) {
    val colors = LocalStatusColors.current
    val (icon: ImageVector, tint, label) = when (e.kind) {
        ChangeKinds.APP_INSTALLED -> Triple(Icons.Filled.AddCircle, MaterialTheme.colorScheme.primary, stringResource(R.string.event_app_installed))
        ChangeKinds.APP_REMOVED -> Triple(Icons.Filled.Delete, MaterialTheme.colorScheme.onSurfaceVariant, stringResource(R.string.event_app_removed))
        ChangeKinds.APP_UPDATED -> Triple(Icons.Filled.Update, MaterialTheme.colorScheme.onSurfaceVariant, stringResource(R.string.event_app_updated))
        ChangeKinds.PERMISSION_GRANTED -> Triple(Icons.Filled.LockOpen, colors.onAttention, stringResource(R.string.event_permission_granted))
        ChangeKinds.PERMISSION_REVOKED -> Triple(Icons.Filled.Lock, colors.onGood, stringResource(R.string.event_permission_revoked))
        ChangeKinds.FINDING_NEW -> Triple(Icons.Filled.Warning, if (e.detail?.endsWith("CRITICAL") == true) colors.onCritical else colors.onAttention, stringResource(R.string.event_finding_new))
        ChangeKinds.FINDING_RESOLVED -> Triple(Icons.Filled.CheckCircle, colors.onGood, stringResource(R.string.event_finding_resolved))
        ChangeKinds.SCAN_COMPLETED -> Triple(Icons.Filled.Search, MaterialTheme.colorScheme.onSurfaceVariant, stringResource(R.string.event_scan_completed))
        ChangeKinds.DB_VERSION -> Triple(Icons.Filled.Storage, MaterialTheme.colorScheme.onSurfaceVariant, stringResource(R.string.event_db_version))
        else -> Triple(Icons.Filled.History, MaterialTheme.colorScheme.onSurfaceVariant, e.kind)
    }
    Row(Modifier.fillMaxWidth().clickable(enabled = e.packageName != null, onClick = onClick).padding(vertical = 8.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(24.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            val title = when (e.kind) {
                ChangeKinds.SCAN_COMPLETED -> stringResource(R.string.event_scan_completed_detail, e.title.toIntOrNull() ?: 0, e.detail ?: "")
                ChangeKinds.DB_VERSION -> stringResource(R.string.event_db_version_detail, e.title)
                ChangeKinds.PERMISSION_GRANTED, ChangeKinds.PERMISSION_REVOKED -> e.title + " · " + (e.detail?.substringAfterLast('.') ?: "")
                ChangeKinds.FINDING_NEW, ChangeKinds.FINDING_RESOLVED -> e.title + " · " + (e.detail?.substringBefore('|')?.replace('_', ' ') ?: "")
                else -> e.title
            }
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(title, style = MaterialTheme.typography.bodyMedium)
            Text(formatDateTime(e.at), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SmishingCheckRow(c: SmishingCheckEntity) {
    val colors = LocalStatusColors.current
    val (bg, fg, label) = when (c.verdict) {
        "LIKELY_SCAM" -> Triple(colors.critical, colors.onCritical, stringResource(R.string.smishing_verdict_scam))
        "SUSPICIOUS" -> Triple(colors.attention, colors.onAttention, stringResource(R.string.smishing_verdict_suspicious))
        else -> Triple(colors.good, colors.onGood, stringResource(R.string.smishing_verdict_clean))
    }
    Card(Modifier.fillMaxWidth().padding(bottom = 8.dp), colors = CardDefaults.cardColors(containerColor = bg, contentColor = fg)) {
        Column(Modifier.padding(12.dp)) {
            Text(label + " · " + formatDateTime(c.at), style = MaterialTheme.typography.titleSmall)
            Text(c.preview, style = MaterialTheme.typography.bodySmall, maxLines = 3)
        }
    }
}

@Composable
private fun ExportDialog(passphrase: String, onPassphrase: (String) -> Unit, onDismiss: () -> Unit, onEncrypted: () -> Unit, onPlain: () -> Unit) {
    val strong = passphrase.length >= 8
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.export_dialog_title)) },
        text = {
            Column {
                Text(stringResource(R.string.export_dialog_body), style = MaterialTheme.typography.bodyMedium)
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = onPassphrase,
                    label = { Text(stringResource(R.string.export_passphrase)) },
                    supportingText = { Text(stringResource(R.string.export_passphrase_hint)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    isError = passphrase.isNotEmpty() && !strong,
                    modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                )
            }
        },
        // Encrypted is the default action as soon as a passphrase is typed; plain JSON stays one tap away.
        confirmButton = { TextButton(onClick = onEncrypted, enabled = strong) { Text(stringResource(R.string.export_encrypted)) } },
        dismissButton = {
            Row {
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
                TextButton(onClick = onPlain) { Text(stringResource(R.string.export_plain)) }
            }
        },
    )
}

@Composable
private fun ImportDialogs(step: ImportStep, vm: HistoryViewModel) {
    when (step) {
        is ImportStep.Passphrase -> {
            var pass by rememberSaveable { mutableStateOf("") }
            AlertDialog(
                onDismissRequest = { vm.cancelImport() },
                title = { Text(stringResource(R.string.import_dialog_title)) },
                text = {
                    Column {
                        Text(stringResource(R.string.import_passphrase_body), style = MaterialTheme.typography.bodyMedium)
                        OutlinedTextField(
                            value = pass, onValueChange = { pass = it }, label = { Text(stringResource(R.string.import_passphrase)) }, singleLine = true,
                            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            isError = step.wrong, supportingText = if (step.wrong) ({ Text(stringResource(R.string.import_wrong_passphrase)) }) else null,
                            modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                        )
                    }
                },
                confirmButton = { TextButton(onClick = { vm.startImport(step.uri, pass) }, enabled = pass.isNotEmpty()) { Text(stringResource(R.string.action_unlock)) } },
                dismissButton = { TextButton(onClick = { vm.cancelImport() }) { Text(stringResource(R.string.action_cancel)) } },
            )
        }
        is ImportStep.Preview -> {
            val p = step.preview.parsed
            AlertDialog(
                onDismissRequest = { vm.cancelImport() },
                title = { Text(stringResource(R.string.import_dialog_title)) },
                text = { Text(stringResource(R.string.import_preview_body, p.appVersion, formatDateTime(p.exportedAt), p.scanRuns.size, p.changeEvents.size, p.permissionEvents.size, p.smishingChecks.size)) },
                confirmButton = { TextButton(onClick = { vm.confirmImport() }) { Text(stringResource(R.string.action_import_confirm)) } },
                dismissButton = { TextButton(onClick = { vm.cancelImport() }) { Text(stringResource(R.string.action_cancel)) } },
            )
        }
        ImportStep.Invalid, ImportStep.Empty -> AlertDialog(
            onDismissRequest = { vm.cancelImport() },
            title = { Text(stringResource(R.string.import_dialog_title)) },
            text = { Text(stringResource(if (step is ImportStep.Invalid) R.string.import_invalid else R.string.import_preview_empty)) },
            confirmButton = { TextButton(onClick = { vm.cancelImport() }) { Text(stringResource(R.string.action_ok)) } },
        )
    }
}
