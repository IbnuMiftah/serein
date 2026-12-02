package com.serein.app.data.net

import com.serein.app.BuildConfig
import com.serein.app.data.security.TokenStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

class SereinApiClient(
    baseUrl: String = BuildConfig.API_BASE_URL,
    private val tokenStore: TokenStore,
    certificatePins: Map<String, List<String>> = emptyMap(),
    sslSocketFactory: SSLSocketFactory? = null,
    trustManager: X509TrustManager? = null
) {
    private val normalizedBaseUrl: String

    init {
        val trimmed = baseUrl.trim().trimEnd('/')
        require(trimmed.startsWith("https://")) {
            "API base URL must use https://"
        }
        normalizedBaseUrl = trimmed
    }

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val refreshMutex = Mutex()

    private val _sessionEvents = MutableSharedFlow<SessionEvent>(extraBufferCapacity = 8)
    val sessionEvents: SharedFlow<SessionEvent> = _sessionEvents.asSharedFlow()

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
        .connectTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .readTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .writeTimeout(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .cookieJar(CookieJar.NO_COOKIES)
        .followRedirects(false)
        .followSslRedirects(false)
        .apply {
            if (certificatePins.isNotEmpty()) {
                val builder = CertificatePinner.Builder()
                certificatePins.forEach { (host, pins) ->
                    pins.forEach { pin -> builder.add(host, pin) }
                }
                certificatePinner(builder.build())
            }
            if (sslSocketFactory != null && trustManager != null) {
                sslSocketFactory(sslSocketFactory, trustManager)
            }
        }
        .build()

    suspend fun healthCheck(): ApiResult<HealthResponse> =
        executePublicGet("/healthz") { body ->
            json.decodeFromString(HealthResponse.serializer(), body)
        }

    suspend fun probeUrlRaw(url: String): ApiResult<String> = withContext(Dispatchers.IO) {
        val req = Request.Builder().url(url).get().build()
        try {
            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                if (resp.isSuccessful) {
                    ApiResult.Success("${resp.code} $body")
                } else {
                    ApiResult.HttpError(resp.code, parseError(body, resp.header("Retry-After")))
                }
            }
        } catch (e: IOException) {
            val cleartext = e.message?.contains("CLEARTEXT", ignoreCase = true) == true ||
                e.message?.contains("Socket is closed", ignoreCase = true) == true
            ApiResult.NetworkError(
                message = "Connection blocked or failed.",
                isCleartextBlocked = cleartext
            )
        }
    }

    suspend fun register(req: RegisterRequest): ApiResult<AcceptedResponse> =
        executePublicPost("/v1/auth/register", json.encodeToString(req)) { body ->
            if (body.isBlank()) AcceptedResponse() else json.decodeFromString(AcceptedResponse.serializer(), body)
        }

    suspend fun verifyEmail(req: VerifyEmailRequest): ApiResult<Unit> =
        executePublicPost("/v1/auth/verify-email", json.encodeToString(req)) { Unit }

    suspend fun resendVerification(req: EmailCaptchaRequest): ApiResult<AcceptedResponse> =
        executePublicPost("/v1/auth/resend-verification", json.encodeToString(req)) { body ->
            if (body.isBlank()) AcceptedResponse() else json.decodeFromString(AcceptedResponse.serializer(), body)
        }

    suspend fun login(req: LoginRequest): ApiResult<LoginOutcome> {
        val result = executePublicPost("/v1/auth/login", json.encodeToString(req)) { body ->
            val obj = json.parseToJsonElement(body).jsonObject
            if (obj.containsKey("mfa_token")) {
                LoginOutcome.MfaChallenge(json.decodeFromString(MfaRequired.serializer(), body))
            } else {
                LoginOutcome.Authenticated(json.decodeFromString(TokenPair.serializer(), body))
            }
        }
        if (result is ApiResult.Success && result.data is LoginOutcome.Authenticated) {
            tokenStore.saveTokens(
                accessToken = result.data.pair.accessToken,
                refreshToken = result.data.pair.refreshToken
            )
        }
        return result
    }

    suspend fun authenticatedGetJson(path: String): ApiResult<JsonObject> =
        executeAuthenticated(method = "GET", path = path, jsonPayload = null) { body ->
            json.parseToJsonElement(body).jsonObject
        }

    suspend fun logout() {
        val token = tokenStore.getAccessToken()
        if (!token.isNullOrBlank()) {
            withContext(Dispatchers.IO) {
                val req = Request.Builder()
                    .url(normalizedBaseUrl + "/v1/auth/logout")
                    .header("Authorization", "Bearer $token")
                    .post("{}".toRequestBody(JSON_MEDIA_TYPE))
                    .build()
                runCatching { client.newCall(req).execute().close() }
            }
        }
        tokenStore.clear()
    }

    private suspend fun <T> executePublicGet(path: String, decode: (String) -> T): ApiResult<T> =
        withContext(Dispatchers.IO) {
            val request = Request.Builder()
                .url(normalizedBaseUrl + path)
                .get()
                .build()
            performCall(request, decode)
        }

    private suspend fun <T> executePublicPost(
        path: String,
        jsonPayload: String,
        decode: (String) -> T
    ): ApiResult<T> = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url(normalizedBaseUrl + path)
            .post(jsonPayload.toRequestBody(JSON_MEDIA_TYPE))
            .build()
        performCall(request, decode)
    }

    private suspend fun <T> executeAuthenticated(
        method: String,
        path: String,
        jsonPayload: String?,
        decode: (String) -> T
    ): ApiResult<T> {
        val initialAccess = tokenStore.getAccessToken()
        val firstAttempt = if (!initialAccess.isNullOrBlank()) {
            withContext(Dispatchers.IO) {
                performCall(buildAuthenticatedRequest(method, path, initialAccess, jsonPayload), decode)
            }
        } else {
            ApiResult.HttpError(
                statusCode = 401,
                error = ApiError(code = "unauthenticated", message = "Authentication required.")
            )
        }

        if (firstAttempt !is ApiResult.HttpError || firstAttempt.statusCode != 401) {
            return firstAttempt
        }

        val refreshedAccess = refreshSingleFlight(attemptedAccessToken = initialAccess)
            ?: return firstAttempt

        return withContext(Dispatchers.IO) {
            performCall(buildAuthenticatedRequest(method, path, refreshedAccess, jsonPayload), decode)
        }
    }

    private suspend fun refreshSingleFlight(attemptedAccessToken: String?): String? {
        return refreshMutex.withLock {
            val latestAccess = tokenStore.getAccessToken()
            if (!latestAccess.isNullOrBlank() && latestAccess != attemptedAccessToken) {
                return@withLock latestAccess
            }

            val refreshToken = tokenStore.getRefreshToken()
            if (refreshToken.isNullOrBlank()) {
                tokenStore.clear()
                _sessionEvents.tryEmit(SessionEvent.Unauthenticated)
                return@withLock null
            }

            val refreshOutcome = executePublicPost(
                path = "/v1/auth/refresh",
                jsonPayload = json.encodeToString(RefreshRequest(refreshToken = refreshToken))
            ) { body ->
                json.decodeFromString(TokenPair.serializer(), body)
            }

            when (refreshOutcome) {
                is ApiResult.Success -> {
                    tokenStore.saveTokens(
                        accessToken = refreshOutcome.data.accessToken,
                        refreshToken = refreshOutcome.data.refreshToken
                    )
                    refreshOutcome.data.accessToken
                }
                else -> {
                    tokenStore.clear()
                    _sessionEvents.tryEmit(SessionEvent.Unauthenticated)
                    null
                }
            }
        }
    }

    private fun buildAuthenticatedRequest(
        method: String,
        path: String,
        accessToken: String,
        jsonPayload: String?
    ): Request {
        val builder = Request.Builder()
            .url(normalizedBaseUrl + path)
            .header("Authorization", "Bearer $accessToken")
        when (method) {
            "GET" -> builder.get()
            "POST" -> builder.post((jsonPayload ?: "{}").toRequestBody(JSON_MEDIA_TYPE))
            "PATCH" -> builder.patch((jsonPayload ?: "{}").toRequestBody(JSON_MEDIA_TYPE))
            "DELETE" -> if (jsonPayload != null) {
                builder.delete(jsonPayload.toRequestBody(JSON_MEDIA_TYPE))
            } else {
                builder.delete()
            }
            else -> error("Unsupported HTTP method: $method")
        }
        return builder.build()
    }

    private fun <T> performCall(request: Request, decode: (String) -> T): ApiResult<T> {
        return try {
            client.newCall(request).execute().use { resp ->
                val rawBody = resp.body?.string().orEmpty()
                if (resp.isSuccessful) {
                    try {
                        ApiResult.Success(decode(rawBody))
                    } catch (_: Exception) {
                        ApiResult.HttpError(
                            statusCode = resp.code,
                            error = ApiError(
                                code = "invalid_response",
                                message = "Unexpected server response. Try again."
                            )
                        )
                    }
                } else {
                    ApiResult.HttpError(
                        statusCode = resp.code,
                        error = parseError(rawBody, resp.header("Retry-After"))
                    )
                }
            }
        } catch (e: IOException) {
            val cleartext = e.message?.contains("CLEARTEXT", ignoreCase = true) == true
            ApiResult.NetworkError(
                message = "That didn't work. Check your connection and try again.",
                isCleartextBlocked = cleartext
            )
        }
    }

    private fun parseError(rawBody: String, retryHeader: String?): ApiError {
        val headerSeconds = retryHeader?.trim()?.toIntOrNull()
        val parsed = runCatching { json.decodeFromString(ApiError.serializer(), rawBody) }.getOrNull()
        if (parsed != null) {
            return if (parsed.retryAfterSeconds == null && headerSeconds != null) {
                parsed.copy(retryAfterSeconds = headerSeconds)
            } else {
                parsed
            }
        }
        return ApiError(
            code = "unknown",
            message = "That didn't work. Try again.",
            retryAfterSeconds = headerSeconds
        )
    }

    companion object {
        private const val TIMEOUT_SECONDS = 10L
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
