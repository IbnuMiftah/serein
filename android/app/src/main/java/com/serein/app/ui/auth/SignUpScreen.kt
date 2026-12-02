package com.serein.app.ui.auth

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import com.serein.app.BuildConfig
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinSpacing

@Composable
fun SignUpScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBack: () -> Unit,
    onDisplayNameChange: (String) -> Unit,
    onEmailChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onPolicyAcceptedChange: (Boolean) -> Unit,
    onCaptchaTokenChange: (String) -> Unit,
    onFillDebugCaptcha: () -> Unit,
    onSubmit: () -> Unit,
    onGoToSignIn: () -> Unit,
    onOpenGallery: () -> Unit
) {
    AuthScaffold(
        title = "Create Account",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onBack = onBack,
        onOpenGallery = onOpenGallery,
        bannerError = state.bannerError,
        bannerInfo = state.bannerInfo
    ) {
        Text(
            text = "Only your name, email, and a strong passphrase are needed.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
            SereinTextField(
                value = state.signUpDisplayName,
                onValueChange = onDisplayNameChange,
                label = "Display Name",
                contentDesc = "Display name input",
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Words)
            )

            SereinTextField(
                value = state.signUpEmail,
                onValueChange = onEmailChange,
                label = "Email",
                contentDesc = "Email address input",
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email)
            )

            SereinTextField(
                value = state.signUpPassword,
                onValueChange = onPasswordChange,
                label = "Passphrase",
                contentDesc = "Passphrase input",
                isPassword = true
            )

            PasswordStrengthAndChecklist(result = state.passwordChecklist)
        }

        // Policy acceptance row with >= 48dp touch target.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = SereinDimensions.minInteractiveTouchTarget)
                .clickable(role = Role.Checkbox) {
                    onPolicyAcceptedChange(!state.policyAccepted)
                }
                .padding(vertical = SereinSpacing.xs)
                .semantics {
                    contentDescription = "Accept security policy version ${AuthController.CURRENT_POLICY_VERSION}"
                },
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(SereinSpacing.sm)
        ) {
            Box(
                modifier = Modifier.size(SereinDimensions.minInteractiveTouchTarget),
                contentAlignment = Alignment.Center
            ) {
                Checkbox(
                    checked = state.policyAccepted,
                    onCheckedChange = null
                )
            }
            Text(
                text = "I accept the Serein Security Policy (${AuthController.CURRENT_POLICY_VERSION}).",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f)
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.sm)) {
            SereinTextField(
                value = state.captchaToken,
                onValueChange = onCaptchaTokenChange,
                label = "Verification Token (hCaptcha)",
                contentDesc = "Human verification token input"
            )
            if (BuildConfig.DEBUG) {
                SereinOutlinedButton(
                    text = "Use Dev Test Verification Token",
                    onClick = onFillDebugCaptcha,
                    enabled = !state.isLoading
                )
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)) {
            SereinPrimaryButton(
                text = if (state.isLoading) "Creating Account..." else "Create Account",
                onClick = onSubmit,
                enabled = !state.isLoading
            )
            SereinTonalButton(
                text = "Already have an account? Sign In",
                onClick = onGoToSignIn,
                enabled = !state.isLoading
            )
        }
    }
}
