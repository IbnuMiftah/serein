package com.serein.app.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Primary Accent
val LightPrimary = Color(0xFF1466DC)
val LightOnPrimary = Color(0xFFFFFFFF)
val LightPrimaryContainer = Color(0xFFBED6FF)
val LightOnPrimaryContainer = Color(0xFF123F80)
val LightInversePrimary = Color(0xFF7AADFF)

val DarkPrimary = Color(0xFF7AADFF)
val DarkOnPrimary = Color(0xFF0A1F45)
val DarkPrimaryContainer = Color(0xFF1F3F73)
val DarkOnPrimaryContainer = Color(0xFFD6E4FF)
val DarkInversePrimary = Color(0xFF1466DC)

// Secondary & Tertiary (tertiary* = secondary* per DESIGN.md)
val LightSecondary = Color(0xFF55606E)
val LightOnSecondary = Color(0xFFFFFFFF)
val LightSecondaryContainer = Color(0xFFECEEF0)
val LightOnSecondaryContainer = Color(0xFF44474B)

val DarkSecondary = Color(0xFFAAB1B9)
val DarkOnSecondary = Color(0xFF111418)
val DarkSecondaryContainer = Color(0xFF2B3139)
val DarkOnSecondaryContainer = Color(0xFFC4CCD4)

// Neutral Surfaces
val LightBackground = Color(0xFFF2F5F7)
val LightOnBackground = Color(0xFF303336)
val LightSurface = Color(0xFFF2F5F7)
val LightOnSurface = Color(0xFF303336)
val LightSurfaceVariant = Color(0xFFECEEF0)
val LightOnSurfaceVariant = Color(0xFF44474B)
val LightSurfaceDim = Color(0xFFE6E9EC)
val LightSurfaceBright = Color(0xFFFFFFFF)
val LightSurfaceContainerLowest = Color(0xFFFFFFFF) // Card in light
val LightSurfaceContainerLow = Color(0xFFF7F9FA)
val LightSurfaceContainer = Color(0xFFECEEF0)
val LightSurfaceContainerHigh = Color(0xFFE6E9EC)
val LightSurfaceContainerHighest = Color(0xFFDFE3E8)
val LightInverseSurface = Color(0xFF303336)
val LightInverseOnSurface = Color(0xFFF2F5F7)

val DarkBackground = Color(0xFF111418)
val DarkOnBackground = Color(0xFFE6E9EC)
val DarkSurface = Color(0xFF111418)
val DarkOnSurface = Color(0xFFE6E9EC)
val DarkSurfaceVariant = Color(0xFF232830)
val DarkOnSurfaceVariant = Color(0xFFAAB1B9)
val DarkSurfaceDim = Color(0xFF0C0F12)
val DarkSurfaceBright = Color(0xFF2B3139)
val DarkSurfaceContainerLowest = Color(0xFF0C0F12)
val DarkSurfaceContainerLow = Color(0xFF161A1E)
val DarkSurfaceContainer = Color(0xFF1A1E23) // Card in dark
val DarkSurfaceContainerHigh = Color(0xFF232830)
val DarkSurfaceContainerHighest = Color(0xFF2B3139)
val DarkInverseSurface = Color(0xFFE6E9EC)
val DarkInverseOnSurface = Color(0xFF111418)

// Outline
val LightOutline = Color(0xFF76828F)
val LightOutlineVariant = Color(0xFFD5DBE2)
val DarkOutline = Color(0xFF8A94A1)
val DarkOutlineVariant = Color(0xFF343B44)

// Error
val LightError = Color(0xFFB3261E)
val LightOnError = Color(0xFFFFFFFF)
val LightErrorContainer = Color(0xFFFDE7E6)
val LightOnErrorContainer = Color(0xFF7A1812)

val DarkError = Color(0xFFF2B8B5)
val DarkOnError = Color(0xFF601410)
val DarkErrorContainer = Color(0xFF5C1A17)
val DarkOnErrorContainer = Color(0xFFF9D6D4)

// Scrim
val ScrimColor = Color(0xFF000000)

val LightColorScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryContainer = LightPrimaryContainer,
    onPrimaryContainer = LightOnPrimaryContainer,
    inversePrimary = LightInversePrimary,
    secondary = LightSecondary,
    onSecondary = LightOnSecondary,
    secondaryContainer = LightSecondaryContainer,
    onSecondaryContainer = LightOnSecondaryContainer,
    tertiary = LightSecondary,
    onTertiary = LightOnSecondary,
    tertiaryContainer = LightSecondaryContainer,
    onTertiaryContainer = LightOnSecondaryContainer,
    background = LightBackground,
    onBackground = LightOnBackground,
    surface = LightSurface,
    onSurface = LightOnSurface,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = LightOnSurfaceVariant,
    surfaceDim = LightSurfaceDim,
    surfaceBright = LightSurfaceBright,
    surfaceContainerLowest = LightSurfaceContainerLowest,
    surfaceContainerLow = LightSurfaceContainerLow,
    surfaceContainer = LightSurfaceContainer,
    surfaceContainerHigh = LightSurfaceContainerHigh,
    surfaceContainerHighest = LightSurfaceContainerHighest,
    outline = LightOutline,
    outlineVariant = LightOutlineVariant,
    error = LightError,
    onError = LightOnError,
    errorContainer = LightErrorContainer,
    onErrorContainer = LightOnErrorContainer,
    inverseSurface = LightInverseSurface,
    inverseOnSurface = LightInverseOnSurface,
    scrim = ScrimColor,
    surfaceTint = Color.Transparent
)

val DarkColorScheme = darkColorScheme(
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    primaryContainer = DarkPrimaryContainer,
    onPrimaryContainer = DarkOnPrimaryContainer,
    inversePrimary = DarkInversePrimary,
    secondary = DarkSecondary,
    onSecondary = DarkOnSecondary,
    secondaryContainer = DarkSecondaryContainer,
    onSecondaryContainer = DarkOnSecondaryContainer,
    tertiary = DarkSecondary,
    onTertiary = DarkOnSecondary,
    tertiaryContainer = DarkSecondaryContainer,
    onTertiaryContainer = DarkOnSecondaryContainer,
    background = DarkBackground,
    onBackground = DarkOnBackground,
    surface = DarkSurface,
    onSurface = DarkOnSurface,
    surfaceVariant = DarkSurfaceVariant,
    onSurfaceVariant = DarkOnSurfaceVariant,
    surfaceDim = DarkSurfaceDim,
    surfaceBright = DarkSurfaceBright,
    surfaceContainerLowest = DarkSurfaceContainerLowest,
    surfaceContainerLow = DarkSurfaceContainerLow,
    surfaceContainer = DarkSurfaceContainer,
    surfaceContainerHigh = DarkSurfaceContainerHigh,
    surfaceContainerHighest = DarkSurfaceContainerHighest,
    outline = DarkOutline,
    outlineVariant = DarkOutlineVariant,
    error = DarkError,
    onError = DarkOnError,
    errorContainer = DarkErrorContainer,
    onErrorContainer = DarkOnErrorContainer,
    inverseSurface = DarkInverseSurface,
    inverseOnSurface = DarkInverseOnSurface,
    scrim = ScrimColor,
    surfaceTint = Color.Transparent
)

// Helper: cards use surfaceContainerLowest in light and surfaceContainer in dark
val ColorScheme.card: Color
    get() = if (this.surface == DarkSurface) surfaceContainer else surfaceContainerLowest

// Status Colors outside Material roles (exposed via CompositionLocal)
data class SereinStatusColors(
    val success: Color,
    val onSuccess: Color,
    val successContainer: Color,
    val onSuccessContainer: Color,
    val warning: Color,
    val onWarning: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
    val error: Color,
    val onError: Color,
    val errorContainer: Color,
    val onErrorContainer: Color
)

val LightStatusColors = SereinStatusColors(
    success = Color(0xFF1E6F46),
    onSuccess = Color(0xFFFFFFFF),
    successContainer = Color(0xFFDEF5E8),
    onSuccessContainer = Color(0xFF124D30),
    warning = Color(0xFF8A5300),
    onWarning = Color(0xFFFFFFFF),
    warningContainer = Color(0xFFFDF0D5),
    onWarningContainer = Color(0xFF5C3700),
    error = LightError,
    onError = LightOnError,
    errorContainer = LightErrorContainer,
    onErrorContainer = LightOnErrorContainer
)

val DarkStatusColors = SereinStatusColors(
    success = Color(0xFF7FD4A2),
    onSuccess = Color(0xFF00391D),
    successContainer = Color(0xFF17402B),
    onSuccessContainer = Color(0xFFC9F0DA),
    warning = Color(0xFFF0C36A),
    onWarning = Color(0xFF452B00),
    warningContainer = Color(0xFF4A3410),
    onWarningContainer = Color(0xFFF8E2B0),
    error = DarkError,
    onError = DarkOnError,
    errorContainer = DarkErrorContainer,
    onErrorContainer = DarkOnErrorContainer
)

val LocalSereinStatusColors = staticCompositionLocalOf { LightStatusColors }

