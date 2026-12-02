package com.serein.app.ui.auth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.input.KeyboardType
import com.serein.app.ui.theme.SereinSpacing

@Composable
fun SignInScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBack: () -> Unit,
    onEmailChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onSubmit: () -> Unit,
    onGoToSignUp: () -> Unit,
    onGoToVerifyEmail: () -> Unit,
    onOpenGallery: () -> Unit
) {
    AuthScaffold(
        title = "Sign In",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onBack = onBack,
        onOpenGallery = onOpenGallery,
        bannerError = state.bannerError,
        bannerInfo = state.bannerInfo
    ) {
        Text(
            text = "Sign in to access your tasks.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
            SereinTextField(
                value = state.signInEmail,
                onValueChange = onEmailChange,
                label = "Email",
                contentDesc = "Email address input",
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email)
            )
            SereinTextField(
                value = state.signInPassword,
                onValueChange = onPasswordChange,
                label = "Password",
                contentDesc = "Password input",
                isPassword = true
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
            SereinPrimaryButton(
                text = if (state.isLoading) "Signing In..." else "Sign In",
                onClick = onSubmit,
                enabled = !state.isLoading
            )
            SereinTonalButton(
                text = "Create Account",
                onClick = onGoToSignUp,
                enabled = !state.isLoading
            )
            SereinOutlinedButton(
                text = "Verify Email Code",
                onClick = onGoToVerifyEmail,
                enabled = !state.isLoading
            )
        }
    }
}
