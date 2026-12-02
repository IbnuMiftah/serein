package com.serein.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.serein.app.data.net.SereinApiClient
import com.serein.app.data.security.TokenStore
import com.serein.app.ui.auth.AccountLockedScreen
import com.serein.app.ui.auth.AuthController
import com.serein.app.ui.auth.AuthRoute
import com.serein.app.ui.auth.AuthenticatedHomeScreen
import com.serein.app.ui.auth.MfaChallengePlaceholderScreen
import com.serein.app.ui.auth.SignInScreen
import com.serein.app.ui.auth.SignUpScreen
import com.serein.app.ui.auth.VerifyEmailScreen
import com.serein.app.ui.auth.WelcomeScreen
import com.serein.app.ui.gallery.GalleryScreen
import com.serein.app.ui.theme.SereinTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val tokenStore = TokenStore.create(applicationContext)
        val apiClient = SereinApiClient(
            baseUrl = BuildConfig.API_BASE_URL,
            tokenStore = tokenStore
        )

        setContent {
            val systemDark = isSystemInDarkTheme()
            var darkTheme by remember { mutableStateOf(systemDark) }
            val scope = rememberCoroutineScope()
            val controller = remember(apiClient, scope) {
                AuthController(apiClient = apiClient, scope = scope)
            }
            val uiState by controller.state.collectAsState()

            SereinTheme(darkTheme = darkTheme) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    BackHandler(enabled = uiState.route != AuthRoute.Welcome && uiState.route != AuthRoute.AuthenticatedHome) {
                        val backTarget = when (uiState.route) {
                            AuthRoute.VerifyEmail -> AuthRoute.SignUp
                            AuthRoute.AccountLocked, AuthRoute.MfaChallenge -> AuthRoute.SignIn
                            else -> AuthRoute.Welcome
                        }
                        controller.navigate(backTarget)
                    }

                    when (uiState.route) {
                        AuthRoute.Welcome -> WelcomeScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onSignInClick = { controller.navigate(AuthRoute.SignIn) },
                            onSignUpClick = { controller.navigate(AuthRoute.SignUp) },
                            onRetryHealthCheck = { controller.checkConnection() },
                            onRunDebugCleartextProbe = { controller.runDebugCleartextProbe() },
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.SignUp -> SignUpScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onBack = { controller.navigate(AuthRoute.Welcome) },
                            onDisplayNameChange = controller::updateSignUpDisplayName,
                            onEmailChange = controller::updateSignUpEmail,
                            onPasswordChange = controller::updateSignUpPassword,
                            onPolicyAcceptedChange = controller::togglePolicyAccepted,
                            onCaptchaTokenChange = controller::updateSignUpCaptchaToken,
                            onFillDebugCaptcha = controller::fillDebugCaptchaTokenForSignUp,
                            onSubmit = controller::submitSignUp,
                            onGoToSignIn = { controller.navigate(AuthRoute.SignIn) },
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.VerifyEmail -> VerifyEmailScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onBack = { controller.navigate(AuthRoute.SignUp) },
                            onEmailChange = controller::updatePendingEmail,
                            onOtpDigitsChange = controller::updateOtpDigits,
                            onSubmitVerify = controller::submitVerifyEmail,
                            onResendCaptchaChange = controller::updateResendCaptchaToken,
                            onFillDebugResendCaptcha = controller::fillDebugCaptchaTokenForResend,
                            onSubmitResend = controller::submitResendVerification,
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.SignIn -> SignInScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onBack = { controller.navigate(AuthRoute.Welcome) },
                            onEmailChange = controller::updateSignInEmail,
                            onPasswordChange = controller::updateSignInPassword,
                            onSubmit = controller::submitSignIn,
                            onGoToSignUp = { controller.navigate(AuthRoute.SignUp) },
                            onGoToVerifyEmail = { controller.navigate(AuthRoute.VerifyEmail) },
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.AccountLocked -> AccountLockedScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onBackToSignIn = { controller.navigate(AuthRoute.SignIn) },
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.MfaChallenge -> MfaChallengePlaceholderScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onBackToSignIn = { controller.navigate(AuthRoute.SignIn) },
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.AuthenticatedHome -> AuthenticatedHomeScreen(
                            state = uiState,
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                            onCheckSession = controller::testAuthenticatedSession,
                            onSignOut = controller::signOut,
                            onOpenGallery = { controller.navigate(AuthRoute.Gallery) }
                        )

                        AuthRoute.Gallery -> GalleryScreen(
                            darkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme }
                        )
                    }
                }
            }
        }
    }
}
