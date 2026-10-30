package com.biofield.securitymanager.ui.finding

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.navigation.toRoute
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.repo.Finding
import com.biofield.securitymanager.data.repo.FindingsRepository
import com.biofield.securitymanager.data.repo.ScanRepository
import com.biofield.securitymanager.engine.checks.CheckIds
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.EmptyState
import com.biofield.securitymanager.ui.components.FindingCard
import com.biofield.securitymanager.ui.navigation.FindingRoute
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.util.Locale
import javax.inject.Inject

data class FindingUiState(val finding: Finding? = null, val why: List<String> = emptyList(), val loaded: Boolean = false, val verifying: Boolean = false, val message: String? = null)

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
@HiltViewModel
class FindingDetailViewModel @Inject constructor(
    savedState: SavedStateHandle,
    private val findings: FindingsRepository,
    private val scanRepository: ScanRepository,
    private val loader: BundledDatabaseLoader,
) : ViewModel() {
    private val id = MutableStateFlow(savedState.toRoute<FindingRoute>().id)
    private val verifying = MutableStateFlow(false)
    private val message = MutableStateFlow<String?>(null)

    val state: StateFlow<FindingUiState> = combine(
        id.flatMapLatest { findings.observe(it) }.flatMapLatest { f -> flow { emit(f to explanations(f)) } },
        verifying, message,
    ) { (f, why), v, m -> FindingUiState(f, why, loaded = true, verifying = v, message = m) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), FindingUiState())

    private suspend fun explanations(f: Finding?): List<String> {
        if (f == null || f.result.status != CheckStatus.ATTENTION) return emptyList()
        val lang = Locale.getDefault().language
        return when (f.result.checkId) {
            CheckIds.APP_TRIAGE -> {
                val ids = f.result.detail?.split(',')?.filter { it.isNotBlank() }.orEmpty()
                val rules = loader.get().scamRules.rules
                ids.mapNotNull { rid -> rules.firstOrNull { it.id == rid }?.explanation?.get(lang) }
            }
            else -> emptyList()
        }
    }

    fun verifyAgain() {
        if (verifying.value) return
        viewModelScope.launch {
            verifying.value = true
            try {
                val updated = scanRepository.verifyAgain(id.value)
                if (updated != null) {
                    id.value = updated.id
                    message.value = if (updated.result.status == CheckStatus.ATTENTION) "attention" else "ok"
                }
            } catch (_: Exception) {
                message.value = "error"
            } finally {
                verifying.value = false
            }
        }
    }

    fun consumeMessage() { message.value = null }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FindingDetailScreen(onBack: () -> Unit, onApp: (String) -> Unit, vm: FindingDetailViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val snackbar = remember { SnackbarHostState() }
    val msgOk = stringResource(R.string.verify_resolved)
    val msgAttention = stringResource(R.string.verify_still_attention)
    val msgError = stringResource(R.string.verify_error)
    LaunchedEffect(s.message) {
        when (s.message) {
            "ok" -> snackbar.showSnackbar(msgOk)
            "attention" -> snackbar.showSnackbar(msgAttention)
            "error" -> snackbar.showSnackbar(msgError)
        }
        if (s.message != null) vm.consumeMessage()
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.finding_title)) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
                actions = {
                    s.finding?.result?.packageName?.let { pkg -> TextButton(onClick = { onApp(pkg) }) { Text(stringResource(R.string.finding_open_app)) } }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        val f = s.finding
        if (f == null) {
            if (s.loaded) EmptyState(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.finding_missing_title), stringResource(R.string.finding_missing_body), Modifier.padding(padding))
        } else {
            Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
                FindingCard(
                    finding = f,
                    onFix = { SettingsDeepLinks.perform(context, it) },
                    onVerify = { vm.verifyAgain() },
                    verifying = s.verifying,
                    whyOverride = s.why,
                    instructions = (f.result.fixAction as? FixAction.Instructions)?.let { instructionsText(it.key) },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
private fun instructionsText(key: String): String = when (key) {
    "root" -> stringResource(R.string.instructions_root)
    else -> stringResource(R.string.instructions_generic)
}
