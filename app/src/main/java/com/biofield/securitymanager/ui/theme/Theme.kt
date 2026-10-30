package com.biofield.securitymanager.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// Brand palette (teal-green safety tones). Red is reserved for critical actionable findings.
private val BrandPrimary = Color(0xFF0B5D4B)
private val BrandOnPrimary = Color(0xFFFFFFFF)
private val BrandPrimaryContainer = Color(0xFFA6F2DC)
private val BrandOnPrimaryContainer = Color(0xFF002117)
private val BrandSecondary = Color(0xFF4B635B)
private val BrandSecondaryContainer = Color(0xFFCDE9DD)
private val BrandTertiary = Color(0xFF3F6375)
private val BrandTertiaryContainer = Color(0xFFC2E8FD)

private val LightScheme = lightColorScheme(
    primary = BrandPrimary,
    onPrimary = BrandOnPrimary,
    primaryContainer = BrandPrimaryContainer,
    onPrimaryContainer = BrandOnPrimaryContainer,
    secondary = BrandSecondary,
    secondaryContainer = BrandSecondaryContainer,
    tertiary = BrandTertiary,
    tertiaryContainer = BrandTertiaryContainer,
    background = Color(0xFFF7FBF8),
    surface = Color(0xFFF7FBF8),
)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF8AD6C0),
    onPrimary = Color(0xFF003828),
    primaryContainer = Color(0xFF00513D),
    onPrimaryContainer = BrandPrimaryContainer,
    secondary = Color(0xFFB2CCC1),
    secondaryContainer = Color(0xFF344C44),
    tertiary = Color(0xFFA7CBE0),
    tertiaryContainer = Color(0xFF264B5C),
    background = Color(0xFF0F1513),
    surface = Color(0xFF0F1513),
)

/** Semantic status colours that survive dynamic colour. Severity is always shown with icon + text too. */
data class StatusColors(
    val good: Color,
    val onGood: Color,
    val attention: Color,
    val onAttention: Color,
    val critical: Color,
    val onCritical: Color,
    val neutral: Color,
    val onNeutral: Color,
)

val LocalStatusColors = staticCompositionLocalOf {
    StatusColors(
        good = Color(0xFFC8F2DE), onGood = Color(0xFF07371F),
        attention = Color(0xFFFFE2B4), onAttention = Color(0xFF4D2E00),
        critical = Color(0xFFFFDAD6), onCritical = Color(0xFF410002),
        neutral = Color(0xFFE2E8E5), onNeutral = Color(0xFF2E3330),
    )
}

private val LightStatus = StatusColors(
    good = Color(0xFFC8F2DE), onGood = Color(0xFF07371F),
    attention = Color(0xFFFFE2B4), onAttention = Color(0xFF4D2E00),
    critical = Color(0xFFFFDAD6), onCritical = Color(0xFF410002),
    neutral = Color(0xFFE2E8E5), onNeutral = Color(0xFF2E3330),
)
private val DarkStatus = StatusColors(
    good = Color(0xFF1E4D37), onGood = Color(0xFFC8F2DE),
    attention = Color(0xFF5C3F00), onAttention = Color(0xFFFFE2B4),
    critical = Color(0xFF7A1C17), onCritical = Color(0xFFFFDAD6),
    neutral = Color(0xFF3A403D), onNeutral = Color(0xFFE2E8E5),
)

/** Body text slightly larger with >=1.5 line height so Devanagari stays legible (roadmap 6.6). */
private val AppTypography = Typography().let { t ->
    t.copy(
        bodyLarge = t.bodyLarge.copy(fontSize = 16.sp, lineHeight = 26.sp),
        bodyMedium = t.bodyMedium.copy(fontSize = 15.sp, lineHeight = 23.sp),
        bodySmall = t.bodySmall.copy(fontSize = 13.sp, lineHeight = 20.sp),
        labelLarge = t.labelLarge.copy(fontSize = 15.sp, lineHeight = 22.sp),
        titleMedium = TextStyle(fontSize = 17.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
        titleLarge = t.titleLarge.copy(fontSize = 22.sp, lineHeight = 32.sp),
    )
}

@Composable
fun PhoneGuardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkScheme
        else -> LightScheme
    }
    CompositionLocalProvider(LocalStatusColors provides if (darkTheme) DarkStatus else LightStatus) {
        MaterialTheme(colorScheme = colorScheme, typography = AppTypography, content = content)
    }
}
