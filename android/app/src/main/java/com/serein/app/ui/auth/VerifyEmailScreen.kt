package com.serein.app.ui.auth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import com.serein.app.BuildConfig
import com.serein.app.ui.theme.SereinDimensions
import com.serein.app.ui.theme.SereinShapes
import com.serein.app.ui.theme.SereinSpacing
import com.serein.app.ui.theme.card

@Composable
fun VerifyEmailScreen(
    state: AuthUiState,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onBack: () -> Unit,
    onEmailChange: (String) -> Unit,
    onOtpDigitsChange: (List<String>) -> Unit,
    onSubmitVerify: () -> Unit,
    onResendCaptchaChange: (String) -> Unit,
    onFillDebugResendCaptcha: () -> Unit,
    onSubmitResend: () -> Unit,
    onOpenGallery: () -> Unit
) {
    AuthScaffold(
        title = "Verify Email",
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme,
        onBack = onBack,
        onOpenGallery = onOpenGallery,
        bannerError = state.bannerError,
        bannerInfo = state.bannerInfo
    ) {
        Text(
            text = "Enter the 6-digit verification code sent to your email address. It expires in 10 minutes.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        SereinTextField(
            value = state.pendingVerificationEmail,
            onValueChange = onEmailChange,
            label = "Email",
            contentDesc = "Email address to verify",
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email)
        )

        OtpCodeInput(
            digits = state.otpDigits,
            onDigitsChange = onOtpDigitsChange
        )

        SereinPrimaryButton(
            text = if (state.isLoading) "Verifying..." else "Verify Email",
            onClick = onSubmitVerify,
            enabled = !state.isLoading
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
                verticalArrangement = Arrangement.spacedBy(SereinSpacing.md)
            ) {
                Text(
                    text = "Need a New Code?",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                SereinTextField(
                    value = state.resendCaptchaToken,
                    onValueChange = onResendCaptchaChange,
                    label = "Verification Token (hCaptcha)",
                    contentDesc = "Verification token for resending code"
                )
                if (BuildConfig.DEBUG) {
                    SereinOutlinedButton(
                        text = "Use Dev Test Verification Token",
                        onClick = onFillDebugResendCaptcha,
                        enabled = !state.isLoading
                    )
                }
                SereinTonalButton(
                    text = "Resend Code",
                    onClick = onSubmitResend,
                    enabled = !state.isLoading
                )
            }
        }
    }
}
