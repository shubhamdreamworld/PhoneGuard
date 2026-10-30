package com.biofield.securitymanager.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.biofield.securitymanager.R
import com.biofield.securitymanager.data.repo.Finding
import com.biofield.securitymanager.model.CheckStatus
import com.biofield.securitymanager.model.FixAction
import com.biofield.securitymanager.ui.common.CheckTexts

/** Compact row used on Home (top three) and in lists; tapping opens the full five-part card. */
@Composable
fun FindingRow(finding: Finding, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val r = finding.result
    val copy = CheckTexts.copy(r.checkId)
    Card(modifier = modifier.fillMaxWidth().clickable(onClick = onClick), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Row(modifier = Modifier.padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 12.dp).sizeIn(minHeight = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            if (r.packageName != null) { AppIcon(r.packageName, size = 36); Spacer(Modifier.width(12.dp)) }
            Column(Modifier.weight(1f)) {
                Text(r.subject?.let { "$it · " + stringResource(copy.title) } ?: stringResource(copy.title), style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(4.dp))
                SeverityBadge(r.status, r.severity)
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null)
        }
    }
}

/**
 * The five-part finding card: What we checked -> What we found -> Why it matters -> Fix -> Verify again.
 * `whyOverride` lets app-level findings inject rule explanations from the bundled database.
 */
@Composable
fun FindingCard(
    finding: Finding,
    onFix: (FixAction) -> Unit,
    onVerify: () -> Unit,
    verifying: Boolean,
    modifier: Modifier = Modifier,
    whyOverride: List<String> = emptyList(),
    instructions: String? = null,
) {
    val r = finding.result
    val copy = CheckTexts.copy(r.checkId)
    Card(modifier = modifier.fillMaxWidth(), colors = CardDefaults.elevatedCardColors()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (r.packageName != null) { AppIcon(r.packageName, size = 40); Spacer(Modifier.width(12.dp)) }
                Column(Modifier.weight(1f)) {
                    Text(r.subject ?: stringResource(copy.title), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                    if (r.subject != null) Text(stringResource(copy.title), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                SeverityBadge(r.status, r.severity)
                AssistChip(onClick = {}, enabled = false, label = { Text(stringResource(CheckTexts.harmLabel(r.harm))) })
            }

            // 1. What we checked
            CardSection(stringResource(R.string.card_what_we_checked)) {
                Text(stringResource(copy.checked), style = MaterialTheme.typography.bodyMedium)
            }
            // 2. What we found
            CardSection(stringResource(R.string.card_what_we_found)) {
                val found = when (r.status) {
                    CheckStatus.PASS -> stringResource(copy.foundPass)
                    CheckStatus.ATTENTION -> stringResource(copy.foundAttention)
                    CheckStatus.UNAVAILABLE -> stringResource(R.string.found_unavailable)
                    CheckStatus.ERROR -> stringResource(R.string.found_error)
                    CheckStatus.SUPPORTED -> stringResource(copy.foundPass)
                }
                Text(found, style = MaterialTheme.typography.bodyMedium)
                if (r.evidence.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    for (e in r.evidence) {
                        Row(Modifier.padding(vertical = 2.dp)) {
                            Text("•", modifier = Modifier.width(14.dp))
                            Text(if (e.value.isBlank()) e.label else "${e.label}: ${e.value}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        }
                    }
                }
                Spacer(Modifier.height(6.dp))
                val meta = buildString {
                    append(stringResource(R.string.checked_at, formatDateTime(r.timestamp)))
                    r.confidence?.let { append(" · "); append(stringResource(R.string.confidence_pct, (it * 100).toInt())) }
                }
                Text(meta, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            // 3. Why it matters
            if (r.status == CheckStatus.ATTENTION || whyOverride.isNotEmpty()) {
                CardSection(stringResource(R.string.card_why_it_matters)) {
                    if (whyOverride.isNotEmpty()) whyOverride.forEach { Text(it, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 6.dp)) }
                    else Text(stringResource(copy.why), style = MaterialTheme.typography.bodyMedium)
                }
            }
            // 4. Fix
            val fix = r.fixAction
            if (r.status == CheckStatus.ATTENTION || r.status == CheckStatus.UNAVAILABLE) {
                CardSection(stringResource(R.string.card_fix)) {
                    if (instructions != null) Text(instructions, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 8.dp))
                    if (fix != null && fix !is FixAction.Instructions) {
                        Button(onClick = { onFix(fix) }, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) { Text(stringResource(CheckTexts.fixLabel(r))) }
                    }
                }
            }
            // 5. Verify again
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = onVerify, enabled = !verifying, modifier = Modifier.fillMaxWidth().sizeIn(minHeight = 48.dp)) {
                if (verifying) CircularProgressIndicator(Modifier.width(18.dp).height(18.dp), strokeWidth = 2.dp)
                else Icon(Icons.Filled.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.card_verify_again))
            }
        }
    }
}

@Composable
private fun CardSection(title: String, content: @Composable () -> Unit) {
    Spacer(Modifier.height(14.dp))
    Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
    Spacer(Modifier.height(4.dp))
    content()
}
