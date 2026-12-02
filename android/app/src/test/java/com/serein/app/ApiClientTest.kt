package com.serein.app

import com.serein.app.data.net.ApiResult
import com.serein.app.data.net.SereinApiClient
import com.serein.app.data.net.SessionEvent
import com.serein.app.data.security.TokenStore
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

class ApiClientTest {

    private lateinit var server: MockWebServer
    private lateinit var clientCerts: HandshakeCertificates

    @Before
    fun setUp() {
        val localhostCert = HeldCertificate.Builder()
            .addSubjectAlternativeName(InetAddress.getByName("127.0.0.1").canonicalHostName)
            .addSubjectAlternativeName("localhost")
            .build()

        val serverCerts = HandshakeCertificates.Builder()
            .heldCertificate(localhostCert)
            .build()

        clientCerts = HandshakeCertificates.Builder()
            .addTrustedCertificate(localhostCert.certificate)
            .build()

        server = MockWebServer()
        server.useHttps(serverCerts.sslSocketFactory(), false)
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun baseHttpsUrl(): String = "https://localhost:${server.port}"

    private fun createClient(tokenStore: TokenStore): SereinApiClient = SereinApiClient(
        baseUrl = baseHttpsUrl(),
        tokenStore = tokenStore,
        sslSocketFactory = clientCerts.sslSocketFactory(),
        trustManager = clientCerts.trustManager
    )

    @Test(expected = IllegalArgumentException::class)
    fun rejectsCleartextHttpBaseUrl() {
        val store = TokenStore(InMemoryKeyValueStore(), JvmAesGcmCryptoBox())
        SereinApiClient(
            baseUrl = "http://localhost:8443",
            tokenStore = store
        )
    }

    @Test
    fun attachesBearerAndIgnoresCookiesEvenIfSetCookieReturned() = runBlocking {
        val store = TokenStore(InMemoryKeyValueStore(), JvmAesGcmCryptoBox())
        store.saveTokens("access-token-abc", "refresh-token-xyz")
        val client = createClient(store)

        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .addHeader("Set-Cookie", "session=should-not-be-sent; HttpOnly; Secure")
                .setBody("""{"status":"ok"}""")
        )
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"id":"u1"}""")
        )

        val hRes = client.healthCheck()
        assertTrue(hRes is ApiResult.Success)
        val req1 = server.takeRequest()
        assertNull(req1.getHeader("Authorization"))
        assertNull(req1.getHeader("Cookie"))

        val meRes = client.authenticatedGetJson("/v1/me")
        assertTrue(meRes is ApiResult.Success)
        val req2 = server.takeRequest()
        assertEquals("Bearer access-token-abc", req2.getHeader("Authorization"))
        assertNull("Client must never attach Cookie headers", req2.getHeader("Cookie"))
    }

    @Test
    fun singleFlightRefreshExecutesExactlyOnceAcrossFiveConcurrent401s() = runBlocking {
        val store = TokenStore(InMemoryKeyValueStore(), JvmAesGcmCryptoBox())
        store.saveTokens("expired-access-0", "refresh-token-0")
        val client = createClient(store)

        val refreshCalls = AtomicInteger(0)
        val newAccessCalls = AtomicInteger(0)

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                return when (request.path) {
                    "/v1/auth/refresh" -> {
                        val n = refreshCalls.incrementAndGet()
                        // Slow slightly to maximize concurrency overlap before mutex release.
                        Thread.sleep(50)
                        if (n > 1 || !request.body.readUtf8().contains("refresh-token-0")) {
                            MockResponse().setResponseCode(401).setBody("""{"code":"unauthenticated","message":"Reuse detected"}""")
                        } else {
                            MockResponse().setResponseCode(200).setBody(
                                """{
                                  "token_type":"Bearer",
                                  "access_token":"fresh-access-1",
                                  "access_expires_in":600,
                                  "refresh_token":"fresh-refresh-1",
                                  "refresh_expires_in":604800,
                                  "user":{"id":"u1","email":"u1@example.com","display_name":"User One","roles":["member"]}
                                }""".trimIndent()
                            )
                        }
                    }
                    "/v1/me" -> {
                        when (request.getHeader("Authorization")) {
                            "Bearer fresh-access-1" -> {
                                newAccessCalls.incrementAndGet()
                                MockResponse().setResponseCode(200).setBody("""{"id":"u1"}""")
                            }
                            else -> MockResponse().setResponseCode(401).setBody("""{"code":"unauthenticated","message":"Expired"}""")
                        }
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val results = (1..5).map {
            async { client.authenticatedGetJson("/v1/me") }
        }.awaitAll()

        assertEquals("Single-flight mutex must permit only 1 refresh request", 1, refreshCalls.get())
        assertEquals("All 5 requests must retry with the rotated token", 5, newAccessCalls.get())
        assertTrue(results.all { it is ApiResult.Success })
        assertEquals("fresh-access-1", store.getAccessToken())
        assertEquals("fresh-refresh-1", store.getRefreshToken())
    }

    @Test
    fun refreshFailureClearsTokensAndEmitsUnauthenticated() = runBlocking {
        val store = TokenStore(InMemoryKeyValueStore(), JvmAesGcmCryptoBox())
        store.saveTokens("expired-access", "revoked-refresh")
        val client = createClient(store)

        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"code":"unauthenticated","message":"Expired"}"""))
        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"code":"unauthenticated","message":"Revoked"}"""))

        var emitted: SessionEvent? = null
        val job = launch {
            emitted = client.sessionEvents.first()
        }

        val res = client.authenticatedGetJson("/v1/me")
        assertTrue(res is ApiResult.HttpError && res.statusCode == 401)
        job.join()

        assertEquals(SessionEvent.Unauthenticated, emitted)
        assertNull(store.getAccessToken())
        assertNull(store.getRefreshToken())
    }

    @Test
    fun parses429RetryAfterAndErrorEnvelope() = runBlocking {
        val store = TokenStore(InMemoryKeyValueStore(), JvmAesGcmCryptoBox())
        val client = createClient(store)

        server.enqueue(
            MockResponse()
                .setResponseCode(429)
                .addHeader("Retry-After", "900")
                .setBody("""{"code":"too_many_attempts","message":"Too many attempts. Try again later.","correlation_id":"cid-123","retry_after_seconds":900}""")
        )

        val res = client.login(com.serein.app.data.net.LoginRequest("user@example.com", "wrong"))
        assertTrue(res is ApiResult.HttpError)
        val err = res as ApiResult.HttpError
        assertEquals(429, err.statusCode)
        assertEquals("too_many_attempts", err.error.code)
        assertEquals("cid-123", err.error.correlationId)
        assertEquals(900, err.error.retryAfterSeconds)
    }
}
