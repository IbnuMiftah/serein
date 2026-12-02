package com.serein.app.ui.auth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import com.serein.app.BuildConfig
import com.serein.app.ui.theme.LocalSereinStatusColors
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.card

@Composable
fun WelcomeScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onSignInClick: () -> Unit,
    onSignUpClick: () -> Unit,
    onRetryHealthCheck: () -> Unit,
    onRunDebugCleartextProbe: () -> Unit,
    onOpenGallery: () -> Unit
) {
    AuthScaffold(
        title = "Serein",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onOpenGallery = onOpenGallery,
        bannerError = state.bannerError,
        bannerInfo = state.bannerInfo
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
            Text(
                text = "Focus on what matters.",
                style = MaterialTheme.typography.headlineLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = "Private tasks and account security backed by HTTPS and encrypted tokens.",
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
            SereinPrimaryButton(
                text = "Sign In",
                onClick = onSignInClick
            )
            SereinTonalButton(
                text = "Create Account",
                onClick = onSignUpClick
            )
        }

        ConnectionStatusCard(
            status = state.connectionStatus,
            debugCleartextProbeResult = state.debugCleartextProbeResult,
            onRetry = onRetryHealthCheck,
            onRunDebugCleartextProbe = onRunDebugCleartextProbe
        )
    }
}

@Composable
private fun ConnectionStatusCard(
    status: ConnectionStatus,
    debugCleartextProbeResult: String?,
    onRetry: () -> Unit,
    onRunDebugCleartextProbe: () -> Unit
) {
    val statusColors = LocalSereinStatusColors.current
    val (icon, label, tint) = when (status) {
        ConnectionStatus.Checking -> Triple(Icons.Default.Sync, "Checking HTTPS connection...", MaterialTheme.colorScheme.primary)
        ConnectionStatus.Connected -> Triple(Icons.Default.CheckCircle, "HTTPS connection healthy", statusColors.success)
        is ConnectionStatus.Failed -> Triple(Icons.Default.Error, status.message, MaterialTheme.colorScheme.error)
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .semantics { contentDescription = "Server connection status card" },
        shape = SereinShapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.card),
        elevation = CardDefaults.cardElevation(defaultElevation = SereinDimensions.elevationCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(SereinDimensions.cardPadding),
            verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
            ) {
                Icon(
                    imageVector = Icons.Default.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(SereinSpacing.xl)
                )
                Text(
                    text = "Connection Status",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = tint,
                    modifier = Modifier.size(SereinSpacing.lg)
                )
                Text(
                    text = label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            SereinOutlinedButton(
                text = "Check Connection",
                onClick = onRetry
            )

            if (BuildConfig.DEBUG) {
                SereinOutlinedButton(
                    text = "Debug: Verify Cleartext Blocked",
                    onClick = onRunDebugCleartextProbe
                )
                if (!debugCleartextProbeResult.isNullOrBlank()) {
                    Text(
                        text = debugCleartextProbeResult,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
