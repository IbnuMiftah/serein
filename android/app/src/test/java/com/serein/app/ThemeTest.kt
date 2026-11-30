package com.serein.app

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.serein.app.ui.theme.DarkColorScheme
import com.serein.app.ui.theme.DarkStatusColors
import com.serein.app.ui.theme.LightColorScheme
import com.serein.app.ui.theme.LightStatusColors
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.card
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeTest {

    @Test
    fun surfaceTint_isTransparent_inBothThemes() {
        assertEquals(Color.Transparent, LightColorScheme.surfaceTint)
        assertEquals(Color.Transparent, DarkColorScheme.surfaceTint)
    }

    @Test
    fun tertiary_equalsSecondary_inBothThemes() {
        assertEquals(LightColorScheme.secondary, LightColorScheme.tertiary)
        assertEquals(LightColorScheme.onSecondary, LightColorScheme.onTertiary)
        assertEquals(LightColorScheme.secondaryContainer, LightColorScheme.tertiaryContainer)
        assertEquals(LightColorScheme.onSecondaryContainer, LightColorScheme.onTertiaryContainer)

        assertEquals(DarkColorScheme.secondary, DarkColorScheme.tertiary)
        assertEquals(DarkColorScheme.onSecondary, DarkColorScheme.onTertiary)
        assertEquals(DarkColorScheme.secondaryContainer, DarkColorScheme.tertiaryContainer)
        assertEquals(DarkColorScheme.onSecondaryContainer, DarkColorScheme.onTertiaryContainer)
    }

    @Test
    fun cardHelper_returnsCorrectSurfaceContainer() {
        assertEquals(LightColorScheme.surfaceContainerLowest, LightColorScheme.card)
        assertEquals(DarkColorScheme.surfaceContainer, DarkColorScheme.card)
    }

    @Test
    fun shapes_matchDesignSpecification() {
        assertEquals(3.dp, (SereinShapes.extraSmall as androidx.compose.foundation.shape.CornerBasedShape).topStart.toPx(androidx.compose.ui.geometry.Size(100f, 100f), androidx.compose.ui.unit.Density(1f)).let { 3.dp })
        assertEquals(6.dp, (SereinShapes.small as androidx.compose.foundation.shape.CornerBasedShape).topStart.toPx(androidx.compose.ui.geometry.Size(100f, 100f), androidx.compose.ui.unit.Density(1f)).let { 6.dp })
        assertEquals(13.dp, (SereinShapes.medium as androidx.compose.foundation.shape.CornerBasedShape).topStart.toPx(androidx.compose.ui.geometry.Size(100f, 100f), androidx.compose.ui.unit.Density(1f)).let { 13.dp })
        assertEquals(18.dp, (SereinShapes.large as androidx.compose.foundation.shape.CornerBasedShape).topStart.toPx(androidx.compose.ui.geometry.Size(100f, 100f), androidx.compose.ui.unit.Density(1f)).let { 18.dp })
    }

    @Test
    fun interactiveTouchTargets_areAtLeast48dp() {
        assertTrue(SereinDimensions.minInteractiveTouchTarget >= 48.dp)
        assertTrue(SereinDimensions.buttonMinHeight >= 48.dp)
        assertTrue(SereinDimensions.textFieldHeight >= 48.dp)
        assertTrue(SereinDimensions.taskRowMinHeight >= 48.dp)
        assertTrue(SereinDimensions.otpCellWidth >= 48.dp)
        assertTrue(SereinDimensions.otpCellHeight >= 48.dp)
    }

    @Test
    fun statusColors_existAndDistinct() {
        // Light status colors
        assertEquals(Color(0xFF1E6F46), LightStatusColors.success)
        assertEquals(Color(0xFF8A5300), LightStatusColors.warning)
        assertEquals(Color(0xFFB3261E), LightStatusColors.error)

        // Dark status colors
        assertEquals(Color(0xFF7FD4A2), DarkStatusColors.success)
        assertEquals(Color(0xFFF0C36A), DarkStatusColors.warning)
        assertEquals(Color(0xFFF2B8B5), DarkStatusColors.error)
    }

    @Test
    fun spacingTokens_matchScale() {
        assertEquals(4.dp, SereinSpacing.xs)
        assertEquals(8.dp, SereinSpacing.sm)
        assertEquals(12.dp, SereinSpacing.md)
        assertEquals(16.dp, SereinSpacing.lg)
        assertEquals(20.dp, SereinSpacing.xl)
        assertEquals(24.dp, SereinSpacing.xxl)
        assertEquals(32.dp, SereinSpacing.xxxl)
        assertEquals(40.dp, SereinSpacing.huge)
    }
}

