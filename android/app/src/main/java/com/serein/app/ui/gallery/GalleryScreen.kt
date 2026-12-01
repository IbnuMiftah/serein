package com.serein.app.ui.gallery

import android.content.res.Configuration
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.tooling.preview.Preview
import com.serein.app.ui.theme.LocalSereinStatusColors
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinMotion
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.SereinTheme
import com.serein.app.ui.theme.card
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun GalleryScreen(
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    modifier: Modifier = Modifier
) {
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showSheet by remember { mutableStateOf(false) }
    var showConfirmDialog by remember { mutableStateOf(false) }
    val sheetState = rememberModalBottomSheetState()

    Scaffold(
        modifier = modifier.fillMaxSize(),
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .windowInsetsPadding(WindowInsets.statusBars)
                    .padding(horizontal = SereinDimensions.screenHorizontalPadding, vertical = SereinSpacing.md),
                horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Component Gallery",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f)
                )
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = SereinDimensions.screenHorizontalPadding)
                .padding(bottom = SereinSpacing.huge),
            verticalArrangement = Arrangement.spacedBy(SereinSpacing.xxl)
        ) {
            // Section: Buttons
            GallerySection(title = "Buttons") {
                Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
                    Button(
                        onClick = { },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary
                        ),
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(text = "Filled Button (Primary)", style = MaterialTheme.typography.labelLarge)
                    }

                    FilledTonalButton(
                        onClick = { },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer
                        ),
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(text = "Tonal Button", style = MaterialTheme.typography.labelLarge)
                    }

                    OutlinedButton(
                        onClick = { },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        border = ButtonDefaults.outlinedButtonBorder(enabled = true).copy(
                            width = SereinDimensions.borderWidthThin,
                            brush = SolidColor(MaterialTheme.colorScheme.outline)
                        ),
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(
                            text = "Outlined Button",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }

                    TextButton(
                        onClick = { },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(
                            text = "Text Button",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }

                    Button(
                        onClick = { showConfirmDialog = true },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError
                        ),
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(text = "Destructive Action", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }

            // Section: Text Fields
            GallerySection(title = "Text Fields") {
                var normalText by remember { mutableStateOf("") }
                var focusedText by remember { mutableStateOf("Focused state demonstration") }
                var errorText by remember { mutableStateOf("invalid-email") }

                Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
                    OutlinedTextField(
                        value = normalText,
                        onValueChange = { normalText = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.textFieldMinHeight),
                        label = { Text("Email address", style = MaterialTheme.typography.bodyMedium) },
                        placeholder = { Text("you@example.com", style = MaterialTheme.typography.bodyLarge) },
                        shape = SereinShapes.small,
                        colors = OutlinedTextFieldDefaults.colors(
                            unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedContainerColor = MaterialTheme.colorScheme.card,
                            focusedContainerColor = MaterialTheme.colorScheme.card
                        )
                    )

                    OutlinedTextField(
                        value = focusedText,
                        onValueChange = { focusedText = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = SereinDimensions.textFieldMinHeight),
                        label = { Text("Focused Field", style = MaterialTheme.typography.bodyMedium) },
                        shape = SereinShapes.small,
                        colors = OutlinedTextFieldDefaults.colors(
                            unfocusedBorderColor = MaterialTheme.colorScheme.primary,
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedContainerColor = MaterialTheme.colorScheme.card,
                            focusedContainerColor = MaterialTheme.colorScheme.card
                        )
                    )

                    Column {
                        OutlinedTextField(
                            value = errorText,
                            onValueChange = { errorText = it },
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = SereinDimensions.textFieldMinHeight),
                            label = { Text("Recovery Email", style = MaterialTheme.typography.bodyMedium) },
                            isError = true,
                            trailingIcon = {
                                Icon(
                                    imageVector = Icons.Default.Error,
                                    contentDescription = "Error",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            },
                            shape = SereinShapes.small,
                            colors = OutlinedTextFieldDefaults.colors(
                                errorBorderColor = MaterialTheme.colorScheme.error,
                                errorContainerColor = MaterialTheme.colorScheme.card
                            )
                        )
                        Text(
                            text = "Enter a valid email address.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.padding(start = SereinSpacing.sm, top = SereinSpacing.xs)
                        )
                    }
                }
            }

            // Section: Password Field with Strength Meter + Checklist
            GallerySection(title = "Password Field & Strength Meter") {
                PasswordSection()
            }

            // Section: OTP Field (6 cells)
            GallerySection(title = "OTP Input (6 cells)") {
                OtpInputSection()
            }

            // Section: Badges & Status Badges
            GallerySection(title = "Badges & Status Badges") {
                val statusColors = LocalSereinStatusColors.current
                Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm),
                        verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
                    ) {
                        SereinBadge(text = "Default Badge", selected = false)
                        SereinBadge(text = "Selected Badge", selected = true)
                    }

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm),
                        verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
                    ) {
                        StatusBadge(
                            text = "Verified",
                            icon = Icons.Default.CheckCircle,
                            containerColor = statusColors.successContainer,
                            contentColor = statusColors.onSuccessContainer
                        )
                        StatusBadge(
                            text = "Expiring Soon",
                            icon = Icons.Default.Warning,
                            containerColor = statusColors.warningContainer,
                            contentColor = statusColors.onWarningContainer
                        )
                        StatusBadge(
                            text = "Locked",
                            icon = Icons.Default.Error,
                            containerColor = statusColors.errorContainer,
                            contentColor = statusColors.onErrorContainer
                        )
                    }
                }
            }

            // Section: Card
            GallerySection(title = "Card") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = SereinShapes.medium,
                    elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.card,
                        contentColor = MaterialTheme.colorScheme.onSurface
                    )
                ) {
                    Column(
                        modifier = Modifier.padding(SereinDimensions.cardPadding),
                        verticalArrangement = Arrangement.spacedBy(SereinSpacing.xs)
                    ) {
                        Text(
                            text = "Security Posture Card",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Audit chain verified. Two-person approval is active for all administrator operations.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            // Section: Task Row + Checkbox
            GallerySection(title = "Task Row & Checkbox") {
                var task1Done by remember { mutableStateOf(false) }
                var task2Done by remember { mutableStateOf(true) }

                Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.xs)) {
                    TaskRow(
                        title = "Verify audit log integrity hash",
                        meta = "Due today · Security",
                        checked = task1Done,
                        onCheckedChange = { task1Done = it }
                    )
                    TaskRow(
                        title = "Enable TOTP two-factor authentication",
                        meta = "Completed · Authentication",
                        checked = task2Done,
                        onCheckedChange = { task2Done = it }
                    )
                }
            }

            // Section: Feedback & Overlays (Snackbar, Bottom Sheet, Dialog)
            GallerySection(title = "Dialogs & Feedback") {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm),
                    verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
                ) {
                    FilledTonalButton(
                        onClick = {
                            scope.launch {
                                snackbarHostState.showSnackbar(
                                    message = "Task completed · Undo",
                                    actionLabel = "Undo",
                                    duration = SnackbarDuration.Short
                                )
                            }
                        },
                        modifier = Modifier.heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(text = "Snackbar", style = MaterialTheme.typography.labelLarge)
                    }

                    FilledTonalButton(
                        onClick = { showSheet = true },
                        modifier = Modifier.heightIn(min = SereinDimensions.buttonMinHeight),
                        shape = SereinShapes.small,
                        contentPadding = PaddingValues(
                            horizontal = SereinDimensions.buttonPaddingHorizontal,
                            vertical = SereinSpacing.sm
                        )
                    ) {
                        Text(text = "Bottom Sheet", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }
        }
    }

    // Modal Bottom Sheet
    if (showSheet) {
        ModalBottomSheet(
            onDismissRequest = { showSheet = false },
            sheetState = sheetState,
            shape = SereinShapes.large,
            containerColor = MaterialTheme.colorScheme.card,
            contentColor = MaterialTheme.colorScheme.onSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = SereinDimensions.screenHorizontalPadding)
                    .padding(bottom = SereinSpacing.xxxl),
                verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)
            ) {
                Text(
                    text = "New Security Task",
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    text = "Modal sheet surface rendered with 18 dp radius, drag handle, and neutral elevation.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(
                    onClick = {
                        scope.launch { sheetState.hide() }.invokeOnCompletion {
                            if (!sheetState.isVisible) {
                                showSheet = false
                            }
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = SereinDimensions.buttonMinHeight),
                    shape = SereinShapes.small,
                    contentPadding = PaddingValues(
                        horizontal = SereinDimensions.buttonPaddingHorizontal,
                        vertical = SereinSpacing.sm
                    )
                ) {
                    Text(text = "Done", style = MaterialTheme.typography.labelLarge)
                }
            }
        }
    }

    // Confirm Dialog
    if (showConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmDialog = false },
            shape = SereinShapes.large,
            containerColor = MaterialTheme.colorScheme.card,
            title = {
                Text(
                    text = "Delete Account?",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            },
            text = {
                Text(
                    text = "All personal tasks and sessions will be permanently purged. This action cannot be undone.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                Button(
                    onClick = { showConfirmDialog = false },
                    modifier = Modifier.heightIn(min = SereinDimensions.buttonMinHeight),
                    shape = SereinShapes.small,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    contentPadding = PaddingValues(
                        horizontal = SereinDimensions.buttonPaddingHorizontal,
                        vertical = SereinSpacing.sm
                    )
                ) {
                    Text(text = "Delete Account", style = MaterialTheme.typography.labelLarge)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showConfirmDialog = false },
                    modifier = Modifier.heightIn(min = SereinDimensions.buttonMinHeight),
                    shape = SereinShapes.small,
                    contentPadding = PaddingValues(
                        horizontal = SereinDimensions.buttonPaddingHorizontal,
                        vertical = SereinSpacing.sm
                    )
                ) {
                    Text(text = "Cancel", style = MaterialTheme.typography.labelLarge)
                }
            }
        )
    }
}

@Composable
private fun GallerySection(
    title: String,
    content: @Composable () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurface
        )
        content()
    }
}

@Composable
private fun PasswordSection() {
    var password by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }

    val hasMinLength = password.length >= 12
    val hasNotBreached = password.isNotEmpty() && password != "password1234"
    val hasNotName = password.isNotEmpty() && !password.lowercase().contains("admin")

    val score = listOf(hasMinLength, hasNotBreached, hasNotName, password.length >= 16).count { it }
    val (strengthLabel, strengthColor) = when {
        password.isEmpty() -> "None" to MaterialTheme.colorScheme.onSurfaceVariant
        score <= 1 -> "Weak" to MaterialTheme.colorScheme.error
        score == 2 -> "Fair" to LocalSereinStatusColors.current.warning
        score == 3 -> "Good" to MaterialTheme.colorScheme.primary
        else -> "Strong" to LocalSereinStatusColors.current.success
    }

    Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = SereinDimensions.textFieldMinHeight),
            label = { Text("Password", style = MaterialTheme.typography.bodyMedium) },
            singleLine = true,
            visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            trailingIcon = {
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
            },
            shape = SereinShapes.small,
            colors = OutlinedTextFieldDefaults.colors(
                unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                focusedBorderColor = MaterialTheme.colorScheme.primary,
                unfocusedContainerColor = MaterialTheme.colorScheme.card,
                focusedContainerColor = MaterialTheme.colorScheme.card
            )
        )

        // 4-segment strength meter
        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.xs)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(SereinSpacing.xs)
            ) {
                for (i in 1..4) {
                    val active = score >= i
                    val segmentColor by animateColorAsState(
                        targetValue = if (active) strengthColor else MaterialTheme.colorScheme.outlineVariant,
                        animationSpec = tween(
                            durationMillis = SereinMotion.DurationFastMs,
                            easing = FastOutSlowInEasing
                        ),
                        label = "segmentColor"
                    )
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = SereinDimensions.passwordMeterHeight)
                            .background(segmentColor, shape = SereinShapes.extraSmall)
                    )
                }
            }
            Text(
                text = "Strength: $strengthLabel",
                style = MaterialTheme.typography.bodySmall,
                color = strengthColor
            )
        }

        // Checklist with icons
        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.xs)) {
            PasswordRequirement(met = hasMinLength, label = "At least 12 characters")
            PasswordRequirement(met = hasNotBreached, label = "Not on known breached password lists")
            PasswordRequirement(met = hasNotName, label = "Does not contain your name or email")
        }
    }
}

@Composable
private fun PasswordRequirement(met: Boolean, label: String) {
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
private fun OtpInputSection() {
    val digits = remember { mutableStateListOf("", "", "", "", "", "") }
    val focusRequesters = remember { List(6) { FocusRequester() } }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .semantics { contentDescription = "Six digit verification code input" },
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
                    onValueChange = { value ->
                        val char = value.filter { it.isDigit() }.takeLast(1)
                        digits[i] = char
                        if (char.isNotEmpty() && i < 5) {
                            focusRequesters[i + 1].requestFocus()
                        }
                    },
                    modifier = Modifier
                        .focusRequester(focusRequesters[i])
                        .fillMaxWidth(),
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

@Composable
private fun SereinBadge(text: String, selected: Boolean) {
    val containerColor = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.secondaryContainer
    val contentColor = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSecondaryContainer

    Box(
        modifier = Modifier
            .background(containerColor, shape = SereinShapes.extraSmall)
            .padding(
                horizontal = SereinDimensions.badgePaddingHorizontal,
                vertical = SereinDimensions.badgePaddingVertical
            )
    ) {
        Text(text = text, style = MaterialTheme.typography.labelSmall, color = contentColor)
    }
}

@Composable
private fun StatusBadge(
    text: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    containerColor: Color,
    contentColor: Color
) {
    Row(
        modifier = Modifier
            .background(containerColor, shape = SereinShapes.extraSmall)
            .padding(
                horizontal = SereinDimensions.badgePaddingHorizontal,
                vertical = SereinDimensions.badgePaddingVertical
            ),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.xs)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = contentColor,
            modifier = Modifier.size(SereinSpacing.md)
        )
        Text(text = text, style = MaterialTheme.typography.labelSmall, color = contentColor)
    }
}

@Composable
private fun TaskRow(
    title: String,
    meta: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = SereinDimensions.taskRowMinHeight)
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Checkbox,
                onClick = { onCheckedChange(!checked) }
            )
            .padding(vertical = SereinSpacing.xs),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(SereinSpacing.md)
    ) {
        // 24dp checkbox in 48dp touch target
        Box(
            modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget),
            contentAlignment = Alignment.Center
        ) {
            val checkboxColor by animateColorAsState(
                targetValue = if (checked) MaterialTheme.colorScheme.primary else Color.Transparent,
                animationSpec = tween(durationMillis = SereinMotion.DurationFastMs, easing = FastOutSlowInEasing),
                label = "taskCheckboxColor"
            )
            Box(
                modifier = Modifier
                    .size(SereinDimensions.taskCheckboxSize)
                    .background(checkboxColor, shape = SereinShapes.extraSmall)
                    .border(
                        width = SereinDimensions.borderWidthCheckbox,
                        color = if (checked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                        shape = SereinShapes.extraSmall
                    ),
                contentAlignment = Alignment.Center
            ) {
                if (checked) {
                    Icon(
                        imageVector = Icons.Default.Check,
                        contentDescription = "Completed",
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(SereinSpacing.lg)
                    )
                }
            }
        }

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyLarge,
                textDecoration = if (checked) TextDecoration.LineThrough else TextDecoration.None,
                color = if (checked) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = meta,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Preview(
    name = "Gallery Light 1.0x",
    showBackground = true,
    uiMode = Configuration.UI_MODE_NIGHT_NO,
    fontScale = 1.0f
)
@Composable
private fun GalleryLightPreview() {
    SereinTheme(darkTheme = false) {
        GalleryScreen(darkTheme = false, onToggleTheme = {})
    }
}

@Preview(
    name = "Gallery Dark 1.0x",
    showBackground = true,
    uiMode = Configuration.UI_MODE_NIGHT_YES,
    fontScale = 1.0f
)
@Composable
private fun GalleryDarkPreview() {
    SereinTheme(darkTheme = true) {
        GalleryScreen(darkTheme = true, onToggleTheme = {})
    }
}

@Preview(
    name = "Gallery Light 2.0x",
    showBackground = true,
    uiMode = Configuration.UI_MODE_NIGHT_NO,
    fontScale = 2.0f
)
@Composable
private fun GalleryLightLargeFontPreview() {
    SereinTheme(darkTheme = false) {
        GalleryScreen(darkTheme = false, onToggleTheme = {})
    }
}

@Preview(
    name = "Gallery Dark 2.0x",
    showBackground = true,
    uiMode = Configuration.UI_MODE_NIGHT_YES,
    fontScale = 2.0f
)
@Composable
private fun GalleryDarkLargeFontPreview() {
    SereinTheme(darkTheme = true) {
        GalleryScreen(darkTheme = true, onToggleTheme = {})
    }
}


