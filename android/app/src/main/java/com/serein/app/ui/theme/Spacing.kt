package com.serein.app.ui.theme

import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

object SereinSpacing {
    val xs: Dp = 4.dp
    val sm: Dp = 8.dp
    val md: Dp = 12.dp
    val lg: Dp = 16.dp
    val xl: Dp = 20.dp
    val xxl: Dp = 24.dp
    val xxxl: Dp = 32.dp
    val huge: Dp = 40.dp

    val dp4: Dp = 4.dp
    val dp8: Dp = 8.dp
    val dp12: Dp = 12.dp
    val dp16: Dp = 16.dp
    val dp20: Dp = 20.dp
    val dp24: Dp = 24.dp
    val dp32: Dp = 32.dp
    val dp40: Dp = 40.dp
}

object SereinDimensions {
    val minInteractiveTouchTarget: Dp = 48.dp
    val buttonMinHeight: Dp = 48.dp
    val textFieldMinHeight: Dp = 56.dp
    @Deprecated("Use textFieldMinHeight", ReplaceWith("textFieldMinHeight"))
    val textFieldHeight: Dp
        get() = textFieldMinHeight
    val taskRowMinHeight: Dp = 48.dp
    val taskCheckboxSize: Dp = 24.dp
    val otpCellWidth: Dp = 48.dp
    val otpCellHeight: Dp = 56.dp
    val borderWidthThin: Dp = 1.dp
    val borderWidthFocus: Dp = 2.dp
    val borderWidthCheckbox: Dp = 1.5.dp
    val fabSize: Dp = 56.dp
    val maxContentWidth: Dp = 600.dp
    val elevationCard: Dp = 2.dp
    val elevationFloating: Dp = 6.dp
    val badgePaddingVertical: Dp = 2.dp
    val badgePaddingHorizontal: Dp = 6.dp
    val buttonPaddingHorizontal: Dp = 20.dp
    val cardPadding: Dp = 16.dp
    val screenHorizontalPadding: Dp = 16.dp
    val passwordMeterHeight: Dp = 4.dp
}

object SereinMotion {
    const val DurationFastMs: Int = 100
    const val DurationMediumMs: Int = 200
}

