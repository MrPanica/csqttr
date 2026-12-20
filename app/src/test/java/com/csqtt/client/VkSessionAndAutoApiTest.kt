package com.csqtt.client

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.util.concurrent.atomic.AtomicInteger

class VkSessionAndAutoApiTest {

    @Test
    fun mergeVkCookieStringsDeduplicatesWithLatestPrecedence() {
        val merged = mergeVkCookieStrings(
            "remixlang=0; remixsid=old_sid",
            "remixsid=new_sid; remixstid=abc",
        )
        assertEquals("remixlang=0; remixsid=new_sid; remixstid=abc", merged)
        assertTrue(hasVkSessionCookie(merged))
        assertFalse(hasVkSessionCookie("remixlang=0; remixsid="))
        assertFalse(hasVkSessionCookie(""))
    }

    @Test
    fun tokenExpiryHandlesRelativeAndEpochSeconds() {
        val now = 1_700_000_000_000L
        assertEquals(0L, computeVkTokenExpiresAtMs(0L, now))
        assertEquals(now + 3600_000L, computeVkTokenExpiresAtMs(3600L, now))
        assertEquals(1_796_420_000_000L, computeVkTokenExpiresAtMs(1_796_420_000L, now))

        assertFalse(isVkTokenExpiredOrExpiring(0L, now))
        assertFalse(isVkTokenExpiredOrExpiring(now + 10 * 60_000L, now))
        assertTrue(isVkTokenExpiredOrExpiring(now + 4 * 60_000L, now))
        assertTrue(isVkTokenExpiredOrExpiring(now - 1_000L, now))
    }

    @Test
    fun validateOkApiUrlAllowsOnlyHttpsOkHosts() {
        assertEquals(
            "https://calls.okcdn.ru/fb.do",
            VkApi.validateOkApiUrl("https://calls.okcdn.ru/fb.do"),
        )
        assertEquals(
            "https://api.ok.ru/fb.do",
            VkApi.validateOkApiUrl("https://api.ok.ru/fb.do"),
        )
        assertEquals(
            "https://calls.okcdn.ru/fb.do",
            VkApi.validateOkApiUrl(""),
        )
        assertNull(VkApi.validateOkApiUrl("http://calls.okcdn.ru/fb.do"))
        assertNull(VkApi.validateOkApiUrl("https://okcdn.ru.evil.example/fb.do"))
        assertNull(VkApi.validateOkApiUrl("https://calls.okcdn.ru/unexpected"))
    }

    @Test
    fun extractVkCallHashStripsDomainAndQuery() {
        assertEquals(
            "AbCd123",
            VkApi.extractVkCallHash("https://vk.com/call/join/AbCd123?foo=bar#frag"),
        )
        assertEquals(
            "XyZ_987",
            VkApi.extractVkCallHash("https://vk.ru/call/join/XyZ_987/"),
        )
    }

    @Test
    fun vkApiFallsBackToOkCdnAndHangsUpViaOkApi() {
        val callsStartHits = AtomicInteger(0)
        val okMethods = mutableListOf<String>()
        var capturedConversationId = ""
        lateinit var baseUrl: String

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        try {
            server.createContext("/method/calls.start") { ex ->
                callsStartHits.incrementAndGet()
                replyJson(ex, """{"error":{"error_code":28,"error_msg":"App authorization failed"}}""")
            }
            server.createContext("/method/messages.getCallToken") { ex ->
                val form = parseForm(ex.requestBody.readBytes().toString(Charsets.UTF_8))
                assertEquals("tok_web", form["access_token"])
                replyJson(ex, """{"response":{"token":"call_tok_1","api_base_url":"$baseUrl/fb.do"}}""")
            }
            server.createContext("/fb.do") { ex ->
                val form = parseForm(ex.requestBody.readBytes().toString(Charsets.UTF_8))
                val method = form["method"].orEmpty()
                okMethods.add(method)
                when (method) {
                    "auth.anonymLogin" -> replyJson(ex, """{"session_key":"sess_ok_1"}""")
                    "vchat.startConversation" -> {
                        capturedConversationId = form["conversationId"].orEmpty()
                        replyJson(ex, """{"join_link":"https://vk.com/call/join/OkHash999?attempt=1"}""")
                    }
                    "vchat.hangupConversation" -> {
                        assertEquals(capturedConversationId, form["conversationId"])
                        assertEquals("HUNGUP", form["reason"])
                        replyJson(ex, """{"response":true}""")
                    }
                    else -> replyJson(ex, """{"error_code":3,"error_msg":"unknown"}""")
                }
            }
            server.start()
            baseUrl = "http://127.0.0.1:${server.address.port}"

            val startRes = VkApi.startCallWithEndpoints(
                token = "tok_web",
                preferOkCdn = false,
                vkMethodBaseUrl = "$baseUrl/method/",
                vkCallTokenUrl = "$baseUrl/method/messages.getCallToken",
                defaultOkUrl = "$baseUrl/fb.do",
                allowUnsafeUrlsForTest = true,
            )

            assertTrue(startRes is VkApiResult.Ok)
            val started = (startRes as VkApiResult.Ok).value
            assertEquals(1, callsStartHits.get())
            assertEquals("OkHash999", started.hash)
            assertEquals("$baseUrl/fb.do", started.okApiUrl)
            assertEquals("sess_ok_1", started.okSessionKey)

            val finishRes = VkApi.forceFinishCall("tok_web", started)
            assertTrue(finishRes is VkApiResult.Ok)
            assertEquals(
                listOf("auth.anonymLogin", "vchat.startConversation", "vchat.hangupConversation"),
                okMethods,
            )
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun scrapeWebTokenFallsBackAcrossEndpointsAndDetectsExpiredSession() = runTest {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        try {
            server.createContext("/ru_fail") { ex ->
                ex.sendResponseHeaders(502, -1)
                ex.close()
            }
            server.createContext("/com_ok") { ex ->
                replyJson(ex, """{"type":"okay","data":{"access_token":"fresh_web","user_id":42,"expires":1796420000}}""")
            }
            server.createContext("/expired") { ex ->
                replyJson(ex, """{"type":"error","error_info":"invalid session"}""")
            }
            server.start()
            val base = "http://127.0.0.1:${server.address.port}"

            val ok = VkTokenScraper.scrapeWebTokenAtEndpoints(
                cookies = "remixsid=valid",
                userAgent = "TestUA",
                endpoints = listOf("$base/ru_fail" to "https://vk.ru", "$base/com_ok" to "https://vk.com"),
            )
            assertTrue(ok.isSuccess)
            val payload = ok.getOrThrow()
            assertEquals("fresh_web", payload.token)
            assertEquals("42", payload.userId)
            assertEquals(1796420000L, payload.expiresIn)
            assertEquals("remixsid=valid", payload.cookies)

            val expired = VkTokenScraper.scrapeWebTokenAtEndpoints(
                cookies = "remixsid=dead",
                userAgent = "TestUA",
                endpoints = listOf("$base/expired" to "https://vk.ru"),
            )
            assertTrue(expired.isFailure)
            assertTrue(expired.exceptionOrNull() is VkSessionExpiredException)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun tokenRefresherPreservesSessionOnTransientErrorAndReusesFreshToken() = runTest {
        var persistedToken: String? = null
        val transient = VkTokenRefresher.tryRefreshWith(
            failedToken = "old_tok",
            readCurrentToken = { "old_tok" },
            readCurrentExpiresAtMs = { 0L },
            readCookies = { "remixsid=keep_me" },
            refreshFromCookies = { Result.failure(IOException("timeout")) },
            persistRefreshedToken = { payload, _ -> persistedToken = payload.token },
        )
        assertTrue(transient is VkTokenRefreshOutcome.TransientFailure)
        assertNull(persistedToken)

        var scraperCalls = 0
        val alreadyFresh = VkTokenRefresher.tryRefreshWith(
            failedToken = "old_tok",
            readCurrentToken = { "newer_tok" },
            readCurrentExpiresAtMs = { 2_000_000_000_000L },
            readCookies = { "remixsid=keep_me" },
            refreshFromCookies = {
                scraperCalls++
                Result.success(VkAuthPayload("should_not_run", "1", 0L))
            },
            persistRefreshedToken = { _, _ -> },
            nowMs = { 1_700_000_000_000L },
        )
        assertEquals(0, scraperCalls)
        assertTrue(alreadyFresh is VkTokenRefreshOutcome.Refreshed)
        assertEquals("newer_tok", (alreadyFresh as VkTokenRefreshOutcome.Refreshed).token)
    }

    @Test
    fun autoCallsManagerRefreshesExpiredTokenWithoutClearingSavedSession() = runTest {
        var cleared = false
        var refreshCalls = 0
        val preferFlags = mutableListOf<Boolean>()

        val result = VkAutoCallsManager.executeAutoCallLoop(
            initialToken = "expired_tok",
            count = 2,
            canRefreshToken = true,
            startCall = { token, preferOk ->
                preferFlags.add(preferOk)
                if (token == "expired_tok") {
                    VkApiResult.ApiError(5, "User authorization failed")
                } else {
                    VkApiResult.Ok(
                        VkApi.StartedCall(
                            callId = "c_${preferFlags.size}",
                            hash = "hash_${preferFlags.size}",
                            joinLink = "https://vk.com/call/join/hash_${preferFlags.size}",
                            okApiUrl = "https://calls.okcdn.ru/fb.do",
                            okSessionKey = "sess",
                        )
                    )
                }
            },
            refreshToken = { failed ->
                refreshCalls++
                assertEquals("expired_tok", failed)
                VkTokenRefreshOutcome.Refreshed(
                    token = "fresh_tok",
                    payload = VkAuthPayload("fresh_tok", "123", 3600L, "remixsid=ok"),
                )
            },
            clearStoredToken = { cleared = true },
            onCallCreated = { _, _ -> },
            onLog = { _, _, _, _ -> },
        )

        assertNotNull(result)
        assertEquals(1, refreshCalls)
        assertFalse(cleared)
        assertEquals("fresh_tok", result!!.effectiveToken)
        assertEquals(2, result.createdCalls)
        assertEquals(listOf(false, false, true), preferFlags)
    }

    @Test
    fun autoCallsManagerKeepsSessionOnTransientRefreshErrorAndClearsOnExpiry() = runTest {
        var clearedOnTransient = false
        val transientRes = VkAutoCallsManager.executeAutoCallLoop(
            initialToken = "expired_tok",
            count = 1,
            canRefreshToken = true,
            startCall = { _, _ -> VkApiResult.ApiError(5, "User authorization failed") },
            refreshToken = { VkTokenRefreshOutcome.TransientFailure("network error") },
            clearStoredToken = { clearedOnTransient = true },
            onCallCreated = { _, _ -> },
            onLog = { _, _, _, _ -> },
        )
        assertNull(transientRes)
        assertFalse(clearedOnTransient)

        var clearedOnExpired = false
        val expiredRes = VkAutoCallsManager.executeAutoCallLoop(
            initialToken = "expired_tok",
            count = 1,
            canRefreshToken = true,
            startCall = { _, _ -> VkApiResult.ApiError(5, "User authorization failed") },
            refreshToken = { VkTokenRefreshOutcome.SessionExpired("dead cookie") },
            clearStoredToken = { clearedOnExpired = true },
            onCallCreated = { _, _ -> },
            onLog = { _, _, _, _ -> },
        )
        assertNull(expiredRes)
        assertTrue(clearedOnExpired)
    }

    @Test
    fun tunnelManagerDetectsVkTokenErrorMessages() {
        assertTrue(isVkTokenErrorMessage("Токен VK устарел или не подходит для звонков (API 5: User authorization failed)."))
        assertTrue(isVkTokenErrorMessage("VK error API 5: User authorization failed"))
        assertFalse(isVkTokenErrorMessage("TURN Allocate timeout"))
    }

    private fun parseForm(body: String): Map<String, String> = body
        .split('&')
        .filter { it.isNotBlank() }
        .associate { pair ->
            val parts = pair.split('=', limit = 2)
            URLDecoder.decode(parts[0], "UTF-8") to URLDecoder.decode(parts.getOrElse(1) { "" }, "UTF-8")
        }

    private fun replyJson(ex: com.sun.net.httpserver.HttpExchange, json: String) {
        val bytes = json.toByteArray(Charsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(200, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }
}
