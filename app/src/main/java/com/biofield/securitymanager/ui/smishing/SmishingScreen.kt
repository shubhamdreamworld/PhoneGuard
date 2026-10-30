package com.biofield.securitymanager.ui.smishing

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.data.repo.SmishingRepository
import com.biofield.securitymanager.engine.smishing.SmishingReason
import com.biofield.securitymanager.engine.smishing.SmishingResult
import com.biofield.securitymanager.engine.smishing.SmishingVerdict
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.Locale
import javax.inject.Inject

data class SmishingUiState(val text: String = "", val result: SmishingResult? = null, val analyzing: Boolean = false, val categoryNames: Map<String, String> = emptyMap())

@HiltViewModel
class SmishingViewModel @Inject constructor(private val repo: SmishingRepository, private val loader: BundledDatabaseLoader) : ViewModel() {
    private val _state = MutableStateFlow(SmishingUiState())
    val state: StateFlow<SmishingUiState> = _state.asStateFlow()

    init {
        viewModelScope.launch {
            val lang = Locale.getDefault().language
            _state.update { it.copy(categoryNames = loader.get().lexicon.categories.mapValues { (_, v) -> v.get(lang) }) }
        }
    }

    fun setText(t: String) = _state.update { it.copy(text = t, result = null) }

    fun analyze(source: String) {
        val text = _state.value.text.trim()
        if (text.isBlank() || _state.value.analyzing) return
        viewModelScope.launch {
            _state.update { it.copy(analyzing = true) }
            val r = runCatching { repo.analyzeAndRecord(text, source) }.getOrNull()
            _state.update { it.copy(analyzing = false, result = r) }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SmishingScreen(initialText: String?, onBack: () -> Unit, vm: SmishingViewModel = hiltViewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val colors = LocalStatusColors.current
    LaunchedEffect(initialText) {
        if (!initialText.isNullOrBlank() && s.text.isBlank()) { vm.setText(initialText); vm.analyze("SHARE") }
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.smishing_title)) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text(stringResource(R.string.smishing_intro), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = s.text, onValueChange = vm::setText, modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp),
                placeholder = { Text(stringResource(R.string.smishing_hint)) }, minLines = 4,
            )
            Spacer(Modifier.height(12.dp))
            Button(onClick = { vm.analyze("PASTE") }, enabled = s.text.isNotBlank() && !s.analyzing, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.smishing_check)) }
            val r = s.result
            if (r != null) {
                Spacer(Modifier.height(16.dp))
                val (bg, fg, icon, label) = when (r.verdict) {
                    SmishingVerdict.LIKELY_SCAM -> Q(colors.critical, colors.onCritical, Icons.Filled.Error, stringResource(R.string.smishing_verdict_scam))
                    SmishingVerdict.SUSPICIOUS -> Q(colors.attention, colors.onAttention, Icons.Filled.Warning, stringResource(R.string.smishing_verdict_suspicious))
                    SmishingVerdict.NO_RED_FLAGS -> Q(colors.good, colors.onGood, Icons.Filled.CheckCircle, stringResource(R.string.smishing_verdict_clean))
                }
                Card(colors = CardDefaults.cardColors(containerColor = bg, contentColor = fg), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(icon, contentDescription = null, modifier = Modifier.size(32.dp))
                            Spacer(Modifier.width(12.dp))
                            Text(label, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(stringResource(R.string.smishing_score, r.score), style = MaterialTheme.typography.labelMedium)
                        if (r.reasons.isEmpty()) Text(stringResource(R.string.smishing_no_cues), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 8.dp))
                        r.reasons.forEach { reason -> Text("• " + reasonText(reason, s.categoryNames), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp)) }
                        if (r.urls.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            Text(stringResource(R.string.smishing_links_found), style = MaterialTheme.typography.labelMedium)
                            r.urls.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(stringResource(if (r.verdict == SmishingVerdict.NO_RED_FLAGS) R.string.smishing_clean_caveat else R.string.smishing_advice), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
                Column(Modifier.padding(16.dp)) {
                    Text(stringResource(R.string.report_title), style = MaterialTheme.typography.titleMedium)
                    Text(stringResource(R.string.report_body), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(onClick = { SettingsDeepLinks.dial(context, "1930") }, modifier = Modifier.weight(1f).sizeIn(minHeight = 48.dp)) {
                            Icon(Icons.Filled.Call, contentDescription = null); Spacer(Modifier.width(6.dp)); Text(stringResource(R.string.report_call_1930))
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(stringResource(R.string.report_portals), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(stringResource(R.string.smishing_privacy_note), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

private data class Q(val a: androidx.compose.ui.graphics.Color, val b: androidx.compose.ui.graphics.Color, val c: androidx.compose.ui.graphics.vector.ImageVector, val d: String)

@Composable
private fun reasonText(r: SmishingReason, cats: Map<String, String>): String {
    val (kind, key) = r.key.split(':', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
    val base = when (kind) {
        "url" -> stringResource(
            when (key) {
                "ipLiteralHost" -> R.string.cue_ip_literal
                "punycodeHost" -> R.string.cue_punycode
                "brandLookalike" -> R.string.cue_brand_lookalike
                "brandInHostNotOfficial" -> R.string.cue_brand_in_host
                "shortener" -> R.string.cue_shortener
                "suspiciousTld" -> R.string.cue_suspicious_tld
                "apkLink" -> R.string.cue_apk_link
                "manySubdomains" -> R.string.cue_many_subdomains
                "atSignInUrl" -> R.string.cue_at_sign
                "nonStandardPort" -> R.string.cue_port
                "longUrl" -> R.string.cue_long_url
                "httpNotHttps" -> R.string.cue_http
                else -> R.string.cue_has_url
            },
        )
        "lex" -> cats[key] ?: key
        "combo" -> stringResource(if (key == "otp_pressure") R.string.cue_combo_otp else R.string.cue_combo_link)
        "safe" -> stringResource(R.string.cue_safe_hint)
        else -> r.key
    }
    return if (r.detail.isNotBlank()) "$base (${r.detail})" else base
}
