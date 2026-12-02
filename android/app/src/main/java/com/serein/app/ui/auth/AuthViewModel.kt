package com.serein.app.ui.auth

import com.serein.app.BuildConfig
import com.serein.app.data.net.ApiResult
import com.serein.app.data.net.EmailCaptchaRequest
import com.serein.app.data.net.LoginOutcome
import com.serein.app.data.net.LoginRequest
import com.serein.app.data.net.RegisterRequest
import com.serein.app.data.net.SereinApiClient
import com.serein.app.data.net.SessionEvent
import com.serein.app.data.net.UserSummary
import com.serein.app.data.net.VerifyEmailRequest
import com.serein.app.domain.PasswordChecklist
import com.serein.app.domain.PasswordChecklistResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface AuthRoute {
    data object Welcome : AuthRoute
    data object SignUp : AuthRoute
    data object VerifyEmail : AuthRoute
    data object SignIn : AuthRoute
    data object AccountLocked : AuthRoute
    data object MfaChallenge : AuthRoute
    data object AuthenticatedHome : AuthRoute
    data object Gallery : AuthRoute
}

sealed interface ConnectionStatus {
    data object Checking : ConnectionStatus
    data object Connected : ConnectionStatus
    data class Failed(val message: String) : ConnectionStatus
}

data class AuthUiState(
    val route: AuthRoute = AuthRoute.Welcome,
    val isLoading: Boolean = false,
    val bannerError: String? = null,
    val bannerInfo: String? = null,

    // Welcome health check & debug cleartext probe
    val connectionStatus: ConnectionStatus = ConnectionStatus.Checking,
    val debugCleartextProbeResult: String? = null,

    // Sign Up
    val signUpDisplayName: String = "",
    val signUpEmail: String = "",
    val signUpPassword: String = "",
    val passwordChecklist: PasswordChecklistResult = PasswordChecklist.evaluate(""),
    val policyAccepted: Boolean = false,
    val captchaToken: String = "",

    // Verify Email
    val pendingVerificationEmail: String = "",
    val otpDigits: List<String> = List(6) { "" },
    val resendCaptchaToken: String = "",

    // Sign In
    val signInEmail: String = "",
    val signInPassword: String = "",

    // Account Locked countdown
    val lockSecondsRemaining: Int = 0,

    // MFA Challenge placeholder (ready for T2.5)
    val mfaMethods: List<String> = emptyList(),

    // Authenticated session summary
    val currentUser: UserSummary? = null,
    val meProbeStatus: String? = null
)

class AuthController(
    private val apiClient: SereinApiClient,
    private val scope: CoroutineScope
) {
    private val _state = MutableStateFlow(AuthUiState())
    val state: StateFlow<AuthUiState> = _state.asStateFlow()

    private var lockTimerJob: Job? = null

    init {
        scope.launch {
            apiClient.sessionEvents.collect { event ->
                when (event) {
                    SessionEvent.Unauthenticated -> {
                        _state.update {
                            it.copy(
                                route = AuthRoute.SignIn,
                                isLoading = false,
                                currentUser = null,
                                signInPassword = "",
                                bannerInfo = null,
                                bannerError = "Your session ended. Please sign in again."
                            )
                        }
                    }
                }
            }
        }
        checkConnection()
    }

    fun navigate(route: AuthRoute) {
        if (route != AuthRoute.AccountLocked) {
            lockTimerJob?.cancel()
        }
        _state.update {
            it.copy(
                route = route,
                bannerError = null,
                bannerInfo = null,
                isLoading = false
            )
        }
    }

    fun checkConnection() {
        _state.update { it.copy(connectionStatus = ConnectionStatus.Checking) }
        scope.launch {
            when (val res = apiClient.healthCheck()) {
                is ApiResult.Success -> {
                    val ok = res.data.status == "ok"
                    _state.update {
                        it.copy(
                            connectionStatus = if (ok) {
                                ConnectionStatus.Connected
                            } else {
                                ConnectionStatus.Failed("Server responded unexpectedly.")
                            }
                        )
                    }
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(connectionStatus = ConnectionStatus.Failed("Server unavailable (${res.statusCode})."))
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(connectionStatus = ConnectionStatus.Failed("Cannot reach server over HTTPS."))
                }
            }
        }
    }

    fun runDebugCleartextProbe() {
        if (!BuildConfig.DEBUG) return
        val httpUrl = BuildConfig.API_BASE_URL.replaceFirst("https://", "http://").trimEnd('/') + "/healthz"
        _state.update { it.copy(debugCleartextProbeResult = "Testing cleartext block...") }
        scope.launch {
            when (val res = apiClient.probeUrlRaw(httpUrl)) {
                is ApiResult.NetworkError -> {
                    val note = if (res.isCleartextBlocked) {
                        "Blocked as required (cleartext HTTP disabled)."
                    } else {
                        "Blocked (connection refused or disallowed)."
                    }
                    _state.update { it.copy(debugCleartextProbeResult = note) }
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(debugCleartextProbeResult = "Blocked/rejected (${res.statusCode}).")
                }
                is ApiResult.Success -> _state.update {
                    it.copy(debugCleartextProbeResult = "Unexpected cleartext response!")
                }
            }
        }
    }

    fun updateSignUpDisplayName(value: String) {
        _state.update {
            it.copy(
                signUpDisplayName = value,
                passwordChecklist = PasswordChecklist.evaluate(it.signUpPassword, it.signUpEmail, value)
            )
        }
    }

    fun updateSignUpEmail(value: String) {
        _state.update {
            it.copy(
                signUpEmail = value,
                passwordChecklist = PasswordChecklist.evaluate(it.signUpPassword, value, it.signUpDisplayName)
            )
        }
    }

    fun updateSignUpPassword(value: String) {
        _state.update {
            it.copy(
                signUpPassword = value,
                passwordChecklist = PasswordChecklist.evaluate(value, it.signUpEmail, it.signUpDisplayName)
            )
        }
    }

    fun togglePolicyAccepted(accepted: Boolean) {
        _state.update { it.copy(policyAccepted = accepted) }
    }

    fun updateSignUpCaptchaToken(token: String) {
        _state.update { it.copy(captchaToken = token) }
    }

    fun fillDebugCaptchaTokenForSignUp() {
        if (BuildConfig.DEBUG) {
            _state.update { it.copy(captchaToken = DEBUG_HCAPTCHA_TOKEN) }
        }
    }

    fun submitSignUp() {
        val current = _state.value
        val trimmedName = current.signUpDisplayName.trim()
        val trimmedEmail = current.signUpEmail.trim()
        val captcha = current.captchaToken.trim()

        val validationMsg = when {
            trimmedName.isEmpty() -> "Enter a display name."
            !trimmedEmail.contains("@") -> "Enter a valid email address."
            !current.passwordChecklist.isValid -> "Choose a stronger password that meets all requirements."
            !current.policyAccepted -> "Accept the policy to continue."
            captcha.isEmpty() -> "Complete verification to continue."
            else -> null
        }
        if (validationMsg != null) {
            _state.update { it.copy(bannerError = validationMsg, bannerInfo = null) }
            return
        }

        _state.update { it.copy(isLoading = true, bannerError = null, bannerInfo = null) }
        scope.launch {
            val res = apiClient.register(
                RegisterRequest(
                    email = trimmedEmail,
                    displayName = trimmedName,
                    password = current.signUpPassword,
                    policyVersion = CURRENT_POLICY_VERSION,
                    captchaToken = captcha
                )
            )
            when (res) {
                is ApiResult.Success -> _state.update {
                    it.copy(
                        isLoading = false,
                        route = AuthRoute.VerifyEmail,
                        pendingVerificationEmail = trimmedEmail,
                        signUpPassword = "",
                        otpDigits = List(6) { "" },
                        captchaToken = "",
                        bannerInfo = "If your details are valid, check your email for a 6-digit code.",
                        bannerError = null
                    )
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(
                        isLoading = false,
                        bannerError = calmAuthError(res.error.code, res.error.message)
                    )
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(isLoading = false, bannerError = res.message)
                }
            }
        }
    }

    fun updatePendingEmail(email: String) {
        _state.update { it.copy(pendingVerificationEmail = email) }
    }

    fun updateOtpDigits(digits: List<String>) {
        _state.update { it.copy(otpDigits = digits) }
    }

    fun updateResendCaptchaToken(token: String) {
        _state.update { it.copy(resendCaptchaToken = token) }
    }

    fun fillDebugCaptchaTokenForResend() {
        if (BuildConfig.DEBUG) {
            _state.update { it.copy(resendCaptchaToken = DEBUG_HCAPTCHA_TOKEN) }
        }
    }

    fun submitVerifyEmail() {
        val current = _state.value
        val email = current.pendingVerificationEmail.trim()
        val code = current.otpDigits.joinToString("")
        if (!email.contains("@") || code.length != 6) {
            _state.update { it.copy(bannerError = "Enter your email and 6-digit verification code.") }
            return
        }

        _state.update { it.copy(isLoading = true, bannerError = null, bannerInfo = null) }
        scope.launch {
            when (val res = apiClient.verifyEmail(VerifyEmailRequest(email = email, code = code))) {
                is ApiResult.Success -> _state.update {
                    it.copy(
                        isLoading = false,
                        route = AuthRoute.SignIn,
                        signInEmail = email,
                        signInPassword = "",
                        otpDigits = List(6) { "" },
                        bannerInfo = "Email verified. You can sign in now.",
                        bannerError = null
                    )
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(
                        isLoading = false,
                        bannerError = calmAuthError(res.error.code, res.error.message)
                    )
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(isLoading = false, bannerError = res.message)
                }
            }
        }
    }

    fun submitResendVerification() {
        val current = _state.value
        val email = current.pendingVerificationEmail.trim()
        val captcha = current.resendCaptchaToken.trim()
        if (!email.contains("@") || captcha.isEmpty()) {
            _state.update { it.copy(bannerError = "Enter your email and verification token to resend.") }
            return
        }

        _state.update { it.copy(isLoading = true, bannerError = null, bannerInfo = null) }
        scope.launch {
            val res = apiClient.resendVerification(EmailCaptchaRequest(email = email, captchaToken = captcha))
            when (res) {
                is ApiResult.Success -> _state.update {
                    it.copy(
                        isLoading = false,
                        resendCaptchaToken = "",
                        bannerInfo = "If an unverified account matches that email, a new code was sent.",
                        bannerError = null
                    )
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(
                        isLoading = false,
                        bannerError = calmAuthError(res.error.code, res.error.message)
                    )
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(isLoading = false, bannerError = res.message)
                }
            }
        }
    }

    fun updateSignInEmail(value: String) {
        _state.update { it.copy(signInEmail = value) }
    }

    fun updateSignInPassword(value: String) {
        _state.update { it.copy(signInPassword = value) }
    }

    fun submitSignIn() {
        val current = _state.value
        val email = current.signInEmail.trim()
        if (!email.contains("@") || current.signInPassword.isEmpty()) {
            _state.update { it.copy(bannerError = "Enter your email and password.") }
            return
        }

        _state.update { it.copy(isLoading = true, bannerError = null, bannerInfo = null) }
        scope.launch {
            when (val res = apiClient.login(LoginRequest(email = email, password = current.signInPassword))) {
                is ApiResult.Success -> when (val outcome = res.data) {
                    is LoginOutcome.Authenticated -> _state.update {
                        it.copy(
                            isLoading = false,
                            route = AuthRoute.AuthenticatedHome,
                            currentUser = outcome.pair.user,
                            signInPassword = "",
                            meProbeStatus = null,
                            bannerError = null,
                            bannerInfo = null
                        )
                    }
                    is LoginOutcome.MfaChallenge -> _state.update {
                        it.copy(
                            isLoading = false,
                            route = AuthRoute.MfaChallenge,
                            signInPassword = "",
                            mfaMethods = outcome.challenge.methods,
                            bannerError = null,
                            bannerInfo = null
                        )
                    }
                }
                is ApiResult.HttpError -> {
                    val code = res.error.code
                    if (res.statusCode == 429 || code == "too_many_attempts" || code == "rate_limited") {
                        val seconds = (res.error.retryAfterSeconds ?: DEFAULT_LOCKOUT_SECONDS).coerceAtLeast(1)
                        startLockoutCountdown(seconds)
                    } else {
                        _state.update {
                            it.copy(
                                isLoading = false,
                                signInPassword = "",
                                bannerError = calmAuthError(code, res.error.message)
                            )
                        }
                    }
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(isLoading = false, bannerError = res.message)
                }
            }
        }
    }

    fun testAuthenticatedSession() {
        _state.update { it.copy(meProbeStatus = "Checking session...") }
        scope.launch {
            when (val res = apiClient.authenticatedGetJson("/v1/me")) {
                is ApiResult.Success -> _state.update {
                    it.copy(meProbeStatus = "Session verified over HTTPS.")
                }
                is ApiResult.HttpError -> _state.update {
                    it.copy(meProbeStatus = calmAuthError(res.error.code, res.error.message))
                }
                is ApiResult.NetworkError -> _state.update {
                    it.copy(meProbeStatus = res.message)
                }
            }
        }
    }

    fun signOut() {
        _state.update { it.copy(isLoading = true) }
        scope.launch {
            apiClient.logout()
            _state.update {
                it.copy(
                    isLoading = false,
                    route = AuthRoute.Welcome,
                    currentUser = null,
                    meProbeStatus = null,
                    bannerInfo = "You have been signed out.",
                    bannerError = null
                )
            }
        }
    }

    private fun startLockoutCountdown(seconds: Int) {
        lockTimerJob?.cancel()
        _state.update {
            it.copy(
                isLoading = false,
                route = AuthRoute.AccountLocked,
                signInPassword = "",
                lockSecondsRemaining = seconds,
                bannerError = null,
                bannerInfo = null
            )
        }
        lockTimerJob = scope.launch {
            var remaining = seconds
            while (remaining > 0) {
                delay(1000L)
                remaining -= 1
                _state.update { it.copy(lockSecondsRemaining = remaining) }
            }
        }
    }

    private fun calmAuthError(code: String, serverMessage: String): String = when (code) {
        "invalid_credentials" -> "That didn't work. Try again."
        "captcha_failed" -> "Verification check failed. Try again."
        "too_many_attempts", "rate_limited" -> "Too many attempts. Try again later."
        "unauthenticated" -> "Authentication required. Please sign in."
        "invalid_input" -> "Check your details and try again."
        else -> if (serverMessage.isNotBlank()) serverMessage else "That didn't work. Try again."
    }

    companion object {
        const val CURRENT_POLICY_VERSION = "2026-11-v1"
        const val DEBUG_HCAPTCHA_TOKEN = "10000000-aaaa-bbbb-cccc-000000000001"
        private const val DEFAULT_LOCKOUT_SECONDS = 900
    }
}
