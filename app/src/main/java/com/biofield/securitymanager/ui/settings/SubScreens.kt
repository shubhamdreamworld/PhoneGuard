package com.biofield.securitymanager.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.assets.BundledDatabase
import com.biofield.securitymanager.data.assets.BundledDatabaseLoader
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.KeyValueRow
import com.biofield.securitymanager.ui.components.SectionHeader
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject

@HiltViewModel
class DatabaseInfoViewModel @Inject constructor(val loader: BundledDatabaseLoader) : ViewModel()

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SubScaffold(title: String, onBack: () -> Unit, content: @Composable () -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title) },
                navigationIcon = { IconButton(onClick = onBack, modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) { content() }
    }
}

@Composable
fun PrivacyScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    SubScaffold(stringResource(R.string.settings_privacy), onBack) {
        Text(stringResource(R.string.privacy_headline), style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(stringResource(R.string.privacy_intro), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.privacy_what_we_read))
        Text(stringResource(R.string.privacy_read_items), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.privacy_where_stored))
        Text(stringResource(R.string.privacy_stored_body), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.privacy_never))
        Text(stringResource(R.string.privacy_never_body), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.privacy_rights))
        Text(stringResource(R.string.privacy_rights_body), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(16.dp))
        Button(onClick = { SettingsDeepLinks.openOwnAppInfo(context) }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.settings_verify_no_internet)) }
    }
}

@Composable
fun DatabaseInfoScreen(onBack: () -> Unit, vm: DatabaseInfoViewModel = hiltViewModel()) {
    val db by produceState<BundledDatabase?>(null) { value = vm.loader.get() }
    SubScaffold(stringResource(R.string.settings_database), onBack) {
        val d = db ?: return@SubScaffold
        val age = BundledDatabaseLoader.ageDays(d.manifest.builtAt)
        Text(stringResource(R.string.db_info_intro), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        KeyValueRow(stringResource(R.string.db_info_version), d.manifest.version)
        KeyValueRow(stringResource(R.string.db_info_built), d.manifest.builtAt)
        KeyValueRow(stringResource(R.string.db_info_age), age?.let { stringResource(R.string.days_n, it.toInt()) } ?: "?")
        SectionHeader(stringResource(R.string.db_info_contents))
        KeyValueRow(stringResource(R.string.db_signatures), stringResource(R.string.db_entries_seed, d.signatures.entryCount))
        KeyValueRow(stringResource(R.string.db_trackers), stringResource(R.string.db_entries, d.trackers.trackers.size))
        KeyValueRow(stringResource(R.string.db_scam_rules), stringResource(R.string.db_entries, d.scamRules.rules.size))
        KeyValueRow(stringResource(R.string.db_brands), stringResource(R.string.db_entries, d.brands.brands.size))
        KeyValueRow(
            stringResource(R.string.db_stalkerware),
            if (d.stalkerware.seed) stringResource(R.string.db_entries_seed, d.stalkerware.entryCount) else stringResource(R.string.db_entries_certs, d.stalkerware.entryCount, d.stalkerware.certCount),
        )
        KeyValueRow(stringResource(R.string.db_lexicon), stringResource(R.string.db_entries, d.lexicon.terms.size))
        KeyValueRow(stringResource(R.string.db_url_rules), stringResource(R.string.db_entries, d.urlHeuristics.shorteners.size + d.urlHeuristics.suspiciousTlds.size))
        KeyValueRow(stringResource(R.string.db_permission_texts), stringResource(R.string.db_entries, d.permissionExplanations.groups.size))
        SectionHeader(stringResource(R.string.db_triage_model))
        Text(stringResource(R.string.db_triage_model_body), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
            Text(stringResource(R.string.db_seed_explainer), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(12.dp))
        }
        d.stalkerware.sources.values.firstOrNull()?.let { src ->
            Spacer(Modifier.height(12.dp))
            SectionHeader(stringResource(R.string.db_stalkerware_source))
            Text(stringResource(R.string.db_stalkerware_source_body, src.familyCount, src.retrievedAt), style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(12.dp))
        val context = LocalContext.current
        OutlinedButton(onClick = { SettingsDeepLinks.openPlayStore(context) }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.fix_update_app)) }
    }
}

@Composable
fun LicencesScreen(onBack: () -> Unit) {
    SubScaffold(stringResource(R.string.settings_licences), onBack) {
        Text(stringResource(R.string.licences_intro), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        val items = listOf(
            "AndroidX (Core, AppCompat, Activity, Lifecycle, Navigation, Room, DataStore, WorkManager, Hilt extensions, SplashScreen, ProfileInstaller)" to "Apache License 2.0 — Copyright The Android Open Source Project",
            "Jetpack Compose (UI, Foundation, Material 3, Material Icons Extended)" to "Apache License 2.0 — Copyright The Android Open Source Project",
            "Kotlin Standard Library, kotlinx.coroutines, kotlinx.serialization" to "Apache License 2.0 — Copyright JetBrains s.r.o. and contributors",
            "Dagger / Hilt" to "Apache License 2.0 — Copyright Google LLC",
            "Material Design Icons" to "Apache License 2.0 — Copyright Google LLC",
            "Tracker signatures (names and class prefixes)" to "Derived from the public Exodus Privacy tracker list (reports.exodus-privacy.eu.org), CC BY-SA 4.0 attribution",
            "Stalkerware package names and certificate fingerprints" to "Stalkerware Indicators of Compromise by Echap (github.com/AssoEchap/stalkerware-indicators), CC BY 4.0 — network indicators omitted",
        )
        items.forEach { (name, lic) ->
            Text(name, style = MaterialTheme.typography.titleSmall)
            Text(lic, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(bottom = 12.dp))
        }
        Text(stringResource(R.string.licences_apache_note), style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
fun ListenerDisclosureScreen(onBack: () -> Unit, vm: SettingsViewModel = hiltViewModel()) {
    val context = LocalContext.current
    SubScaffold(stringResource(R.string.settings_listener), onBack) {
        Text(stringResource(R.string.listener_disclosure_title), style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(stringResource(R.string.listener_disclosure_body), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.listener_disclosure_does))
        Text(stringResource(R.string.listener_disclosure_does_body), style = MaterialTheme.typography.bodyMedium)
        SectionHeader(stringResource(R.string.listener_disclosure_never))
        Text(stringResource(R.string.listener_disclosure_never_body), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(16.dp))
        Button(onClick = { vm.setListenerOptIn(true); SettingsDeepLinks.openNotificationListenerSettings(context) }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.listener_enable)) }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = { vm.setListenerOptIn(false); onBack() }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.listener_not_now)) }
    }
}
