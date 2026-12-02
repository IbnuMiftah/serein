package com.serein.app.data.net

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class HealthResponse(
    val status: String
)

@Serializable
data class AcceptedResponse(
    val status: String = "accepted",
    val message: String = ""
)

@Serializable
data class RegisterRequest(
    val email: String,
    @SerialName("display_name") val displayName: String,
    val password: String,
    @SerialName("policy_version") val policyVersion: String,
    @SerialName("captcha_token") val captchaToken: String
)

@Serializable
data class VerifyEmailRequest(
    val email: String,
    val code: String
)

@Serializable
data class EmailCaptchaRequest(
    val email: String,
    @SerialName("captcha_token") val captchaToken: String
)

@Serializable
data class LoginRequest(
    val email: String,
    val password: String
)

@Serializable
data class RefreshRequest(
    @SerialName("refresh_token") val refreshToken: String
)

@Serializable
data class UserSummary(
    val id: String,
    val email: String,
    @SerialName("display_name") val displayName: String,
    val roles: List<String> = emptyList()
)

@Serializable
data class TokenPair(
    @SerialName("token_type") val tokenType: String,
    @SerialName("access_token") val accessToken: String,
    @SerialName("access_expires_in") val accessExpiresIn: Int,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("refresh_expires_in") val refreshExpiresIn: Int,
    val user: UserSummary
)

@Serializable
data class MfaRequired(
    val status: String,
    @SerialName("mfa_token") val mfaToken: String,
    val methods: List<String> = emptyList()
)

@Serializable
data class ApiError(
    val code: String,
    val message: String,
    @SerialName("correlation_id") val correlationId: String = "",
    @SerialName("retry_after_seconds") val retryAfterSeconds: Int? = null
)

sealed interface LoginOutcome {
    data class Authenticated(val pair: TokenPair) : LoginOutcome
    data class MfaChallenge(val challenge: MfaRequired) : LoginOutcome
}

sealed interface ApiResult<out T> {
    data class Success<T>(val data: T) : ApiResult<T>
    data class HttpError(val statusCode: Int, val error: ApiError) : ApiResult<Nothing>
    data class NetworkError(val message: String, val isCleartextBlocked: Boolean = false) : ApiResult<Nothing>
}

sealed interface SessionEvent {
    data object Unauthenticated : SessionEvent
}
