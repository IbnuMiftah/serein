package com.serein.app.ui.auth

import android.provider.Settings
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import com.serein.app.BuildConfig
import com.serein.app.domain.PasswordChecklistResult
import com.serein.app.domain.PasswordStrength
import com.serein.app.ui.theme.LocalSereinStatusColors
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinMotion
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.card

@Composable
fun rememberAnimationsEnabled(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) > 0f
        }.getOrDefault(true)
    }
}

@Composable
fun AuthScaffold(
    title: String,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBack: (() -> Unit)? = null,
    onOpenGallery: (() -> Unit)? = null,
    bannerError: String? = null,
    bannerInfo: String? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .windowInsetsPadding(WindowInsets.statusBars)
                    .padding(horizontal = SereinDimensions.screenHorizontalPadding, vertical = SereinSpacing.md),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
            ) {
                if (onBack != null) {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget)
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Navigate back",
                            tint = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
                Text(
                    text = title,
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f)
                )
                if (BuildConfig.DEBUG && onOpenGallery != null) {
                    IconButton(
                        onClick = onOpenGallery,
                        modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Palette,
                            contentDescription = "Open Component Gallery",
                            tint = MaterialTheme.colorScheme.primary
                        )
                    }
                }
                IconButton(
                    onClick = onToggleTheme,
                    modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget)
                ) {
                    Icon(
                        imageVector = if (darkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                        contentDescription = if (darkTheme) "Switch to Light Mode" else "Switch to Dark Mode",
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding(),
            contentAlignment = Alignment.TopCenter
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = SereinDimensions.maxContentWidth)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = SereinDimensions.screenHorizontalPadding)
                    .padding(bottom = SereinSpacing.huge),
                verticalArrangement = Arrangement.spacedBy(SereinSpacing.lg)
            ) {
                if (!bannerError.isNullOrBlank()) {
                    StatusMessageCard(
                        icon = Icons.Default.Error,
                        text = bannerError,
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        semanticsLabel = "Error: $bannerError"
                    )
                }
                if (!bannerInfo.isNullOrBlank()) {
                    StatusMessageCard(
                        icon = Icons.Default.CheckCircle,
                        text = bannerInfo,
                        containerColor = LocalSereinStatusColors.current.successContainer,
                        contentColor = LocalSereinStatusColors.current.onSuccessContainer,
                        semanticsLabel = "Notice: $bannerInfo"
                    )
                }
                content()
            }
        }
    }
}

@Composable
fun StatusMessageCard(
    icon: ImageVector,
    text: String,
    containerColor: Color,
    contentColor: Color,
    semanticsLabel: String,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier
            .fillMaxWidth()
            .semantics { contentDescription = semanticsLabel },
        shape = SereinShapes.medium,
        colors = CardDefaults.cardColors(containerColor = containerColor),
        elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(SereinDimensions.cardPadding),
            horizontalArrangement = Arrangement.spacedBy(SereinSpacing.md),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(SereinSpacing.xl)
            )
            Text(
                text = text,
                style = MaterialTheme.typography.bodyMedium,
                color = contentColor
            )
        }
    }
}

@Composable
fun SereinPrimaryButton(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = SereinDimensions.buttonMinHeight),
        shape = SereinShapes.small,
        contentPadding = PaddingValues(
            horizontal = SereinDimensions.buttonPaddingHorizontal,
            vertical = SereinSpacing.sm
        )
    ) {
        Text(text = text, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun SereinTonalButton(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = SereinDimensions.buttonMinHeight),
        shape = SereinShapes.small,
        contentPadding = PaddingValues(
            horizontal = SereinDimensions.buttonPaddingHorizontal,
            vertical = SereinSpacing.sm
        )
    ) {
        Text(text = text, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun SereinOutlinedButton(
    text: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = SereinDimensions.buttonMinHeight),
        shape = SereinShapes.small,
        contentPadding = PaddingValues(
            horizontal = SereinDimensions.buttonPaddingHorizontal,
            vertical = SereinSpacing.sm
        )
    ) {
        Text(text = text, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun SereinTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    contentDesc: String,
    modifier: Modifier = Modifier,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    isPassword: Boolean = false,
    isError: Boolean = false,
    supportingText: String? = null
) {
    var passwordVisible by remember { mutableStateOf(false) }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = SereinDimensions.textFieldMinHeight)
            .semantics { contentDescription = contentDesc },
        label = { Text(text = label, style = MaterialTheme.typography.bodyMedium) },
        singleLine = true,
        isError = isError,
        supportingText = supportingText?.let { msg ->
            { Text(text = msg, style = MaterialTheme.typography.bodySmall) }
        },
        visualTransformation = if (isPassword && !passwordVisible) {
            PasswordVisualTransformation()
        } else {
            VisualTransformation.None
        },
        keyboardOptions = if (isPassword) {
            KeyboardOptions(keyboardType = KeyboardType.Password)
        } else {
            keyboardOptions
        },
        trailingIcon = if (isPassword) {
            {
                IconButton(
                    onClick = { passwordVisible = !passwordVisible },
                    modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget)
                ) {
                    Icon(
                        imageVector = if (passwordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                        contentDescription = if (passwordVisible) "Hide password" else "Show password",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            null
        },
        shape = SereinShapes.small,
        colors = OutlinedTextFieldDefaults.colors(
            unfocusedBorderColor = MaterialTheme.colorScheme.outline,
            focusedBorderColor = MaterialTheme.colorScheme.primary,
            errorBorderColor = MaterialTheme.colorScheme.error,
            unfocusedContainerColor = MaterialTheme.colorScheme.card,
            focusedContainerColor = MaterialTheme.colorScheme.card,
            errorContainerColor = MaterialTheme.colorScheme.card
        )
    )
}

@Composable
fun PasswordStrengthAndChecklist(
    result: PasswordChecklistResult
) {
    val animationsEnabled = rememberAnimationsEnabled()
    val duration = if (animationsEnabled) SereinMotion.DurationFastMs else 0

    val strengthColor = when (result.strength) {
        PasswordStrength.NONE -> MaterialTheme.colorScheme.onSurfaceVariant
        PasswordStrength.WEAK -> MaterialTheme.colorScheme.error
        PasswordStrength.FAIR -> LocalSereinStatusColors.current.warning
        PasswordStrength.GOOD -> MaterialTheme.colorScheme.primary
        PasswordStrength.STRONG -> LocalSereinStatusColors.current.success
    }

    Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(SereinSpacing.xs)
        ) {
            for (i in 1..4) {
                val active = result.score >= i
                val color by animateColorAsState(
                    targetValue = if (active) strengthColor else MaterialTheme.colorScheme.outlineVariant,
                    animationSpec = tween(durationMillis = duration, easing = FastOutSlowInEasing),
                    label = "passwordStrengthSegment$i"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = SereinDimensions.passwordMeterHeight)
                        .background(color, shape = SereinShapes.extraSmall)
                )
            }
        }
        Text(
            text = "Strength: ${result.strength.label}",
            style = MaterialTheme.typography.bodySmall,
            color = strengthColor
        )
        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.xs)) {
            PasswordRequirementRow(met = result.hasMinLength, label = "At least 12 characters")
            PasswordRequirementRow(met = result.noPersonalInfo, label = "Does not contain your name or email")
            PasswordRequirementRow(met = result.notRepetitiveOrSequence, label = "Not repetitive characters or simple sequences")
        }
    }
}

@Composable
private fun PasswordRequirementRow(met: Boolean, label: String) {
    val iconColor = if (met) LocalSereinStatusColors.current.success else MaterialTheme.colorScheme.outline
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
    ) {
        Icon(
            imageVector = if (met) Icons.Default.Check else Icons.Default.Close,
            contentDescription = if (met) "Requirement met" else "Requirement unmet",
            tint = iconColor,
            modifier = Modifier.size(SereinSpacing.lg)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = if (met) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
fun OtpCodeInput(
    digits: List<String>,
    onDigitsChange: (List<String>) -> Unit
) {
    val focusRequesters = remember { List(6) { FocusRequester() } }
    val currentJoined = digits.joinToString("").ifEmpty { "empty" }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .semantics(mergeDescendants = true) {
                contentDescription = "Six digit verification code input, current digits: $currentJoined"
            },
        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.xs),
        verticalAlignment = Alignment.CenterVertically
    ) {
        for (i in 0 until 6) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = SereinDimensions.otpCellHeight)
                    .background(MaterialTheme.colorScheme.card, shape = SereinShapes.small)
                    .border(
                        width = if (digits[i].isNotEmpty()) SereinDimensions.borderWidthFocus else SereinDimensions.borderWidthThin,
                        color = if (digits[i].isNotEmpty()) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                        shape = SereinShapes.small
                    )
                    .clickable { focusRequesters[i].requestFocus() }
                    .padding(horizontal = SereinSpacing.xs, vertical = SereinSpacing.xs),
                contentAlignment = Alignment.Center
            ) {
                BasicTextField(
                    value = digits[i],
                    onValueChange = { incoming ->
                        val cleaned = incoming.filter { it.isDigit() }
                        val updated = digits.toMutableList()
                        when {
                            cleaned.length > 1 -> {
                                // Distribute pasted digits starting at cell i (or index 0 if 6 pasted).
                                val start = if (cleaned.length >= 6) 0 else i
                                var pos = 0
                                for (target in start until 6) {
                                    if (pos < cleaned.length) {
                                        updated[target] = cleaned[pos].toString()
                                        pos++
                                    }
                                }
                                onDigitsChange(updated)
                                val nextFocus = (start + pos).coerceAtMost(5)
                                focusRequesters[nextFocus].requestFocus()
                            }
                            cleaned.length == 1 -> {
                                updated[i] = cleaned
                                onDigitsChange(updated)
                                if (i < 5) {
                                    focusRequesters[i + 1].requestFocus()
                                }
                            }
                            else -> {
                                updated[i] = ""
                                onDigitsChange(updated)
                            }
                        }
                    },
                    modifier = Modifier
                        .focusRequester(focusRequesters[i])
                        .fillMaxWidth()
                        .onPreviewKeyEvent { event ->
                            if (event.type == KeyEventType.KeyDown &&
                                event.key == Key.Backspace &&
                                digits[i].isEmpty() &&
                                i > 0
                            ) {
                                val updated = digits.toMutableList()
                                updated[i - 1] = ""
                                onDigitsChange(updated)
                                focusRequesters[i - 1].requestFocus()
                                true
                            } else {
                                false
                            }
                        },
                    textStyle = MaterialTheme.typography.titleMedium.copy(
                        textAlign = TextAlign.Center,
                        color = MaterialTheme.colorScheme.onSurface
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true
                )
            }
        }
    }
}
