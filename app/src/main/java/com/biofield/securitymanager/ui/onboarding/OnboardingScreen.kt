package com.biofield.securitymanager.ui.onboarding

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.QueryStats
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.ui.common.SettingsDeepLinks
import com.biofield.securitymanager.ui.components.TrustBanner
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class OnboardingViewModel @Inject constructor(private val settings: SettingsRepository) : ViewModel() {
    fun finish(onDone: () -> Unit) = viewModelScope.launch { settings.setOnboardingDone(true); onDone() }
}

@Composable
fun OnboardingScreen(onDone: () -> Unit, vm: OnboardingViewModel = hiltViewModel()) {
    var page by rememberSaveable { mutableIntStateOf(0) }
    val context = LocalContext.current
    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }

    Scaffold { padding ->
        Column(Modifier.fillMaxSize().padding(padding).padding(horizontal = 24.dp).verticalScroll(rememberScrollState())) {
            Spacer(Modifier.height(32.dp))
            Icon(Icons.Outlined.Shield, contentDescription = null, modifier = Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.height(16.dp))
            when (page) {
                0 -> {
                    Text(stringResource(R.string.onb1_title), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.onb1_body), style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(16.dp))
                    Bullet(Icons.Filled.CheckCircle, stringResource(R.string.onb1_item1))
                    Bullet(Icons.Filled.CheckCircle, stringResource(R.string.onb1_item2))
                    Bullet(Icons.Filled.CheckCircle, stringResource(R.string.onb1_item3))
                    Bullet(Icons.Filled.CheckCircle, stringResource(R.string.onb1_item4))
                    Spacer(Modifier.height(16.dp))
                    TrustBanner(onVerify = { SettingsDeepLinks.openOwnAppInfo(context) })
                }
                1 -> {
                    Text(stringResource(R.string.onb2_title), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.onb2_body), style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(16.dp))
                    Bullet(Icons.Filled.Block, stringResource(R.string.onb2_item1))
                    Bullet(Icons.Filled.Block, stringResource(R.string.onb2_item2))
                    Bullet(Icons.Filled.Block, stringResource(R.string.onb2_item3))
                    Bullet(Icons.Filled.Block, stringResource(R.string.onb2_item4))
                    Spacer(Modifier.height(16.dp))
                    Text(stringResource(R.string.onb2_footer), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                else -> {
                    Text(stringResource(R.string.onb3_title), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.onb3_body), style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(16.dp))
                    PermissionRow(
                        Icons.Filled.Notifications, stringResource(R.string.onb3_notifications), stringResource(R.string.onb3_notifications_body),
                        stringResource(R.string.action_allow),
                    ) { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) }
                    Spacer(Modifier.height(12.dp))
                    PermissionRow(
                        Icons.Filled.QueryStats, stringResource(R.string.onb3_usage), stringResource(R.string.onb3_usage_body),
                        stringResource(R.string.action_open_settings),
                    ) { SettingsDeepLinks.openUsageAccess(context) }
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.onb3_query_all), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Spacer(Modifier.height(32.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                if (page < 2) TextButton(onClick = { vm.finish(onDone) }, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.action_skip)) } else Spacer(Modifier.width(1.dp))
                Button(onClick = { if (page < 2) page++ else vm.finish(onDone) }, modifier = Modifier.sizeIn(minHeight = 48.dp)) {
                    Text(stringResource(if (page < 2) R.string.action_next else R.string.action_get_started))
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun Bullet(icon: ImageVector, text: String) {
    Row(Modifier.padding(vertical = 6.dp), verticalAlignment = Alignment.Top) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(22.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(12.dp))
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}

@Composable
private fun PermissionRow(icon: ImageVector, title: String, body: String, button: String, onClick: () -> Unit) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            OutlinedButton(onClick = onClick, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(button) }
        }
    }
}
