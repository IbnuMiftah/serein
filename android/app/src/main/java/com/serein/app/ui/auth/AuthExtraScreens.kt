package com.serein.app.ui.auth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.LockClock
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import com.serein.app.ui.theme.LocalSereinStatusColors
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.card

@Composable
fun AccountLockedScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBackToSignIn: () -> Unit,
    onOpenGallery: () -> Unit
) {
    val statusColors = LocalSereinStatusColors.current
    val remaining = state.lockSecondsRemaining.coerceAtLeast(0)
    val mins = remaining / 60
    val secs = remaining % 60
    val formatted = String.format("%d:%02d", mins, secs)
    val lockText = if (remaining > 0) {
        "Too many attempts. Try again in $formatted."
    } else {
        "Wait window elapsed. You can try signing in again now."
    }

    AuthScaffold(
        title = "Account Temporarily Locked",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onBack = onBackToSignIn,
        onOpenGallery = onOpenGallery
    ) {
        StatusMessageCard(
            icon = Icons.Default.Warning,
            text = lockText,
            containerColor = statusColors.warningContainer,
            contentColor = statusColors.onWarningContainer,
            semanticsLabel = lockText
        )

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = SereinShapes.medium,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.card),
            elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(SereinDimensions.cardPadding),
                verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
            ) {
                Text(
                    text = "Why This Happened",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Repeated failed attempts trigger an automatic cooldown to protect your account.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        SereinPrimaryButton(
            text = "Back to Sign In",
            onClick = onBackToSignIn,
            enabled = remaining == 0
        )

        if (remaining > 0) {
            SereinOutlinedButton(
                text = "Return to Sign In Screen",
                onClick = onBackToSignIn
            )
        }
    }
}

@Composable
fun MfaChallengePlaceholderScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBackToSignIn: () -> Unit,
    onOpenGallery: () -> Unit
) {
    AuthScaffold(
        title = "Two-Factor Verification",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onBack = onBackToSignIn,
        onOpenGallery = onOpenGallery
    ) {
        StatusMessageCard(
            icon = Icons.Default.Shield,
            text = "This account requires a second factor. MFA verification screen will complete in T2.5.",
            containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            semanticsLabel = "Multi-factor challenge required"
        )

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = SereinShapes.medium,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.card),
            elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(SereinDimensions.cardPadding),
                verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
            ) {
                Text(
                    text = "Accepted Second Factors",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                val methodsText = if (state.mfaMethods.isEmpty()) {
                    "totp, backup_code"
                } else {
                    state.mfaMethods.joinToString(", ")
                }
                Text(
                    text = methodsText,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        SereinPrimaryButton(
            text = "Back to Sign In",
            onClick = onBackToSignIn
        )
    }
}

@Composable
fun AuthenticatedHomeScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onCheckSession: () -> Unit,
    onSignOut: () -> Unit,
    onOpenGallery: () -> Unit
) {
    val user = state.currentUser
    AuthScaffold(
        title = "Signed In",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onOpenGallery = onOpenGallery,
        bannerError = state.bannerError,
        bannerInfo = state.bannerInfo
    ) {
        StatusMessageCard(
            icon = Icons.Default.LockClock,
            text = "Authenticated session active. Access token kept in memory only.",
            containerColor = LocalSereinStatusColors.current.successContainer,
            contentColor = LocalSereinStatusColors.current.onSuccessContainer,
            semanticsLabel = "Authenticated session active"
        )

        if (user != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = SereinShapes.medium,
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.card),
                elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(SereinDimensions.cardPadding),
                    verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
                ) {
                    Text(
                        text = user.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Roles: ${user.roles.ifEmpty { listOf("member") }.joinToString(", ")}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!state.meProbeStatus.isNullOrBlank()) {
                        Text(
                            text = state.meProbeStatus,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
        }

        SereinTonalButton(
            text = "Verify Session (/v1/me)",
            onClick = onCheckSession,
            enabled = !state.isLoading
        )

        SereinPrimaryButton(
            text = if (state.isLoading) "Signing Out..." else "Sign Out",
            onClick = onSignOut,
            enabled = !state.isLoading
        )
    }
}
