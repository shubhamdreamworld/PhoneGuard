package com.biofield.securitymanager.ui.components

import android.content.pm.PackageManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import com.biofield.securitymanager.R
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.HomeStatus
import com.biofield.securitymanager.model.Severity
import com.biofield.securitymanager.ui.common.CheckTexts
import com.biofield.securitymanager.ui.theme.LocalStatusColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** Severity is always icon + text, never colour alone. */
@Composable
fun SeverityBadge(status: CheckStatus, severity: Severity, modifier: Modifier = Modifier) {
    val colors = LocalStatusColors.current
    val (bg, fg, icon, label) = when {
        status == CheckStatus.ATTENTION && severity == Severity.CRITICAL -> Quad(colors.critical, colors.onCritical, Icons.Filled.Error, stringResource(R.string.severity_critical))
        status == CheckStatus.ATTENTION && severity == Severity.HIGH -> Quad(colors.attention, colors.onAttention, Icons.Filled.Warning, stringResource(R.string.severity_high))
        status == CheckStatus.ATTENTION -> Quad(colors.attention, colors.onAttention, Icons.Filled.Warning, stringResource(R.string.severity_low))
        status == CheckStatus.PASS -> Quad(colors.good, colors.onGood, Icons.Filled.CheckCircle, stringResource(R.string.status_pass))
        status == CheckStatus.UNAVAILABLE -> Quad(colors.neutral, colors.onNeutral, Icons.AutoMirrored.Filled.HelpOutline, stringResource(R.string.status_unavailable))
        status == CheckStatus.ERROR -> Quad(colors.neutral, colors.onNeutral, Icons.Filled.Error, stringResource(R.string.status_error))
        else -> Quad(colors.neutral, colors.onNeutral, Icons.Filled.Info, stringResource(R.string.status_info))
    }
    Surface(color = bg, contentColor = fg, shape = RoundedCornerShape(8.dp), modifier = modifier) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(4.dp))
            Text(label, style = MaterialTheme.typography.labelMedium)
        }
    }
}

private data class Quad(val a: Color, val b: Color, val c: ImageVector, val d: String)

@Composable
fun StatusHero(status: HomeStatus, subtitle: String, modifier: Modifier = Modifier) {
    val colors = LocalStatusColors.current
    val (bg, fg, icon) = when (status) {
        HomeStatus.GOOD -> Triple(colors.good, colors.onGood, Icons.Filled.CheckCircle)
        HomeStatus.NEEDS_ATTENTION -> Triple(colors.attention, colors.onAttention, Icons.Filled.Warning)
        HomeStatus.CRITICAL -> Triple(colors.critical, colors.onCritical, Icons.Filled.Error)
        HomeStatus.UNKNOWN -> Triple(colors.neutral, colors.onNeutral, Icons.Outlined.Shield)
    }
    Surface(color = bg, contentColor = fg, shape = RoundedCornerShape(28.dp), modifier = modifier.fillMaxWidth()) {
        Row(modifier = Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(44.dp))
            Spacer(Modifier.width(16.dp))
            Column {
                Text(stringResource(CheckTexts.homeStatusLabel(status)), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Text(subtitle, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
fun DatabaseVersionLine(version: String, builtAt: String, ageDays: Long?, seed: Boolean, modifier: Modifier = Modifier) {
    val colors = LocalStatusColors.current
    val amber = ageDays != null && ageDays > 30
    val text = if (ageDays != null) stringResource(R.string.db_version_line, version, builtAt, ageDays.toInt()) else stringResource(R.string.db_version_line_unknown, version)
    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.Info, contentDescription = null, modifier = Modifier.size(16.dp), tint = if (amber) colors.onAttention else MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(6.dp))
        Text(
            text + if (seed) " · " + stringResource(R.string.db_seed_label) else "",
            style = MaterialTheme.typography.bodySmall,
            color = if (amber) colors.onAttention else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
fun SectionHeader(text: String, modifier: Modifier = Modifier) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = modifier.padding(top = 16.dp, bottom = 8.dp), color = MaterialTheme.colorScheme.primary)
}

@Composable
fun EmptyState(icon: ImageVector, title: String, body: String, modifier: Modifier = Modifier, action: (@Composable () -> Unit)? = null) {
    Column(modifier = modifier.fillMaxWidth().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(56.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(12.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        if (action != null) { Spacer(Modifier.height(12.dp)); action() }
    }
}

@Composable
fun TrustBanner(onVerify: () -> Unit, modifier: Modifier = Modifier) {
    Card(modifier = modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
        Row(modifier = Modifier.padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Shield, contentDescription = null)
            Spacer(Modifier.width(12.dp))
            Text(stringResource(R.string.trust_banner), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            TextButton(onClick = onVerify, modifier = Modifier.sizeIn(minHeight = 48.dp)) { Text(stringResource(R.string.action_verify)) }
        }
    }
}

/** Real progress only: determinate bar when a total is known, otherwise an indeterminate indicator with the step name. */
@Composable
fun ScanProgressBar(step: String, done: Int, total: Int, currentLabel: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(step, style = MaterialTheme.typography.titleSmall)
                if (currentLabel.isNotBlank()) Text(if (total > 0) "$done / $total · $currentLabel" else currentLabel, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(Modifier.height(8.dp))
        if (total > 0) LinearProgressIndicator(progress = { done.toFloat() / total }, modifier = Modifier.fillMaxWidth().semantics { contentDescription = "$done / $total" })
        else LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
    }
}

/** App icon loaded off the main thread via PackageManager; falls back to a generic Android glyph. */
@Composable
fun AppIcon(packageName: String, modifier: Modifier = Modifier, size: Int = 40) {
    val context = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(initialValue = null, packageName) {
        value = withContext(Dispatchers.IO) {
            try {
                val px = (size * context.resources.displayMetrics.density).toInt().coerceAtLeast(24)
                context.packageManager.getApplicationIcon(packageName).toBitmap(px, px).asImageBitmap()
            } catch (_: PackageManager.NameNotFoundException) { null } catch (_: Exception) { null }
        }
    }
    val bmp = bitmap
    if (bmp != null) Image(bmp, contentDescription = null, modifier = modifier.size(size.dp))
    else Box(modifier.size(size.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(10.dp)), contentAlignment = Alignment.Center) {
        Icon(Icons.Filled.Android, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun KeyValueRow(key: String, value: String, modifier: Modifier = Modifier) {
    Row(modifier = modifier.fillMaxWidth().padding(vertical = 4.dp), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(key, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(0.45f))
        Spacer(Modifier.width(8.dp))
        Text(value, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(0.55f), textAlign = androidx.compose.ui.text.style.TextAlign.End)
    }
}

@Composable
fun ListDivider() = HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp), color = MaterialTheme.colorScheme.outlineVariant)

fun formatDateTime(millis: Long): String = if (millis <= 0) "—" else DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(millis))
fun formatDate(millis: Long): String = if (millis <= 0) "—" else DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(millis))
