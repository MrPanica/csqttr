package com.csqtt.client

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

internal sealed class VkApiResult<out T> {
    data class Ok<T>(val value: T) : VkApiResult<T>()
    data class ApiError(val code: Int, val message: String) : VkApiResult<Nothing>()
    data class Failed(val reason: String) : VkApiResult<Nothing>()
}

internal object VkApi {
    private const val CALLS_START_TIMEOUT_MS = 10_000
    private const val OK_CDN_TIMEOUT_MS = 15_000
    private const val FINISH_TIMEOUT_MS = 8_000
    private const val DEFAULT_OK_API_URL = "https://calls.okcdn.ru/fb.do"
    private const val OK_APPLICATION_KEY = "CGMMEJLGDIHBABABA"
    private const val VK_CALL_TOKEN_URL =
        "https://api.vk.ru/method/messages.getCallToken?v=5.285&client_id=6287487"

    private val TOKEN_INVALID_CODES = setOf(4, 5, 27, 28)

    fun isTokenInvalid(error: VkApiResult.ApiError): Boolean = error.code in TOKEN_INVALID_CODES

    data class StartedCall(
        val callId: String,
        val hash: String,
        val joinLink: String,
        val okApiUrl: String = "",
        val okSessionKey: String = "",
    )

    fun startCall(token: String, preferOkCdn: Boolean = false): VkApiResult<StartedCall> =
        startCallWithEndpoints(
            token = token,
            preferOkCdn = preferOkCdn,
            vkMethodBaseUrl = CsqttConstants.VkAutoHash.API_METHOD_BASE_URL,
            vkCallTokenUrl = VK_CALL_TOKEN_URL,
            defaultOkUrl = DEFAULT_OK_API_URL,
        )

    internal fun startCallWithEndpoints(
        token: String,
        preferOkCdn: Boolean = false,
        vkMethodBaseUrl: String = CsqttConstants.VkAutoHash.API_METHOD_BASE_URL,
        vkCallTokenUrl: String = VK_CALL_TOKEN_URL,
        defaultOkUrl: String = DEFAULT_OK_API_URL,
        allowUnsafeUrlsForTest: Boolean = false,
    ): VkApiResult<StartedCall> {
        val cleanToken = token.trim()
        if (cleanToken.isBlank()) {
            return VkApiResult.ApiError(5, "Empty VK access token")
        }

        if (preferOkCdn) {
            return startCallViaOkCdn(
                token = cleanToken,
                vkCallTokenUrl = vkCallTokenUrl,
                defaultOkUrl = defaultOkUrl,
                allowUnsafeUrlsForTest = allowUnsafeUrlsForTest,
            )
        }

        val primary = request(
            method = "calls.start",
            token = cleanToken,
            params = emptyMap(),
            baseUrl = vkMethodBaseUrl,
            timeoutMs = CALLS_START_TIMEOUT_MS,
        ) { json ->
            val response = json.optJSONObject("response")
            val callId = response?.optString("call_id").orEmpty()
            val joinLink = response?.optString("join_link").orEmpty()
            val hash = response?.optString("ok_join_link")
                ?.takeIf { it.isNotBlank() }
                ?.let(::extractVkCallHash)
                ?.takeIf { it.isNotBlank() }
                ?: extractVkCallHash(joinLink)
            check(callId.isNotBlank() && hash.isNotBlank()) { "пустой call_id/hash в ответе calls.start" }
            StartedCall(callId = callId, hash = hash, joinLink = joinLink)
        }
        if (primary is VkApiResult.Ok) return primary

        val fallback = startCallViaOkCdn(
            token = cleanToken,
            vkCallTokenUrl = vkCallTokenUrl,
            defaultOkUrl = defaultOkUrl,
            allowUnsafeUrlsForTest = allowUnsafeUrlsForTest,
        )
        if (fallback is VkApiResult.Ok) return fallback
        if (fallback is VkApiResult.ApiError) return fallback
        if (primary is VkApiResult.ApiError && isTokenInvalid(primary)) return primary
        return fallback
    }

    internal fun startCallViaOkCdn(
        token: String,
        vkCallTokenUrl: String = VK_CALL_TOKEN_URL,
        defaultOkUrl: String = DEFAULT_OK_API_URL,
        allowUnsafeUrlsForTest: Boolean = false,
    ): VkApiResult<StartedCall> {
        val tokenJson = postFormJson(
            url = vkCallTokenUrl,
            params = listOf(
                "env" to "production",
                "access_token" to token,
            ),
            timeoutMs = OK_CDN_TIMEOUT_MS,
        ).getOrElse { return VkApiResult.Failed(it.message ?: it.javaClass.simpleName) }

        tokenJson.optJSONObject("error")?.let { errorObj ->
            return VkApiResult.ApiError(
                code = errorObj.optInt("error_code", 1),
                message = errorObj.optString("error_msg"),
            )
        }

        val tokenResp = tokenJson.optJSONObject("response")
            ?: return VkApiResult.Failed("messages.getCallToken: отсутствует response")
        val callToken = tokenResp.optString("token").trim()
        if (callToken.isBlank()) {
            return VkApiResult.Failed("messages.getCallToken: отсутствует token")
        }
        val okApiUrl = validateOkApiUrl(
            rawUrl = tokenResp.optString("api_base_url"),
            fallbackUrl = defaultOkUrl,
            allowUnsafeUrlsForTest = allowUnsafeUrlsForTest,
        ) ?: return VkApiResult.Failed("messages.getCallToken: недопустимый api_base_url")

        val deviceId = UUID.randomUUID().toString()
        val sessionData = JSONObject().apply {
            put("auth_token", callToken)
            put("version", 3)
            put("device_id", deviceId)
            put("client_version", "1.0.1")
        }.toString()

        val loginJson = postFormJson(
            url = okApiUrl,
            params = listOf(
                "session_data" to sessionData,
                "device_id" to deviceId,
                "verification_supported" to "true",
                "verification_supported_v" to "1",
                "client" to "test",
                "gen_token" to "true",
                "method" to "auth.anonymLogin",
                "format" to "JSON",
                "application_key" to OK_APPLICATION_KEY,
            ),
            timeoutMs = OK_CDN_TIMEOUT_MS,
        ).getOrElse { return VkApiResult.Failed(it.message ?: it.javaClass.simpleName) }

        val loginErrorCode = loginJson.optInt("error_code", 0)
        if (loginErrorCode != 0) {
            return VkApiResult.Failed(
                "OK auth.anonymLogin ($loginErrorCode): ${loginJson.optString("error_msg")}"
            )
        }
        val sessionKey = loginJson.optString("session_key").trim()
        if (sessionKey.isBlank()) {
            return VkApiResult.Failed("auth.anonymLogin: отсутствует session_key")
        }

        val conversationId = UUID.randomUUID().toString()
        val payload = JSONObject().apply {
            put("is_video", true)
            put("with_join_link", true)
            put("join_by_link", true)
            put("community_user_id", 0)
            put("caller_app_id", 6287487)
        }.toString()

        val callJson = postFormJson(
            url = okApiUrl,
            params = listOf(
                "conversationId" to conversationId,
                "isVideo" to "true",
                "protocolVersion" to "5",
                "createJoinLink" to "true",
                "payload" to payload,
                "onlyAdminCanShareMovie" to "false",
                "externalIds" to "",
                "method" to "vchat.startConversation",
                "format" to "JSON",
                "application_key" to OK_APPLICATION_KEY,
                "session_key" to sessionKey,
            ),
            timeoutMs = OK_CDN_TIMEOUT_MS,
        ).getOrElse { return VkApiResult.Failed(it.message ?: it.javaClass.simpleName) }

        val startErrorCode = callJson.optInt("error_code", 0)
        if (startErrorCode != 0) {
            return VkApiResult.Failed(
                "OK vchat.startConversation ($startErrorCode): ${callJson.optString("error_msg")}"
            )
        }
        val joinLink = callJson.optString("join_link").trim()
        val hash = extractVkCallHash(joinLink)
        if (hash.isBlank()) {
            hangupOkCall(okApiUrl, sessionKey, conversationId)
            return VkApiResult.Failed("vchat.startConversation: отсутствует join_link")
        }
        return VkApiResult.Ok(
            StartedCall(
                callId = conversationId,
                hash = hash,
                joinLink = joinLink,
                okApiUrl = okApiUrl,
                okSessionKey = sessionKey,
            )
        )
    }

    fun forceFinishCall(token: String, call: StartedCall): VkApiResult<Int> =
        forceFinishCall(token, call.callId, call.okApiUrl, call.okSessionKey)

    fun forceFinishCall(
        token: String,
        callId: String,
        okApiUrl: String = "",
        okSessionKey: String = "",
        vkMethodBaseUrl: String = CsqttConstants.VkAutoHash.API_METHOD_BASE_URL,
    ): VkApiResult<Int> {
        if (okApiUrl.isNotBlank() && okSessionKey.isNotBlank()) {
            return hangupOkCall(okApiUrl, okSessionKey, callId)
        }
        return request(
            method = "calls.forceFinish",
            token = token,
            params = mapOf("call_id" to callId),
            baseUrl = vkMethodBaseUrl,
            timeoutMs = FINISH_TIMEOUT_MS,
        ) { json ->
            json.optInt("response", 0)
        }
    }

    private fun hangupOkCall(okApiUrl: String, sessionKey: String, conversationId: String): VkApiResult<Int> {
        val json = postFormJson(
            url = okApiUrl,
            params = listOf(
                "conversationId" to conversationId,
                "reason" to "HUNGUP",
                "method" to "vchat.hangupConversation",
                "format" to "JSON",
                "application_key" to OK_APPLICATION_KEY,
                "session_key" to sessionKey,
            ),
            timeoutMs = FINISH_TIMEOUT_MS,
        ).getOrElse { return VkApiResult.Failed(it.message ?: it.javaClass.simpleName) }

        val errorCode = json.optInt("error_code", 0)
        return if (errorCode != 0) {
            VkApiResult.Failed("OK vchat.hangupConversation ($errorCode): ${json.optString("error_msg")}")
        } else {
            VkApiResult.Ok(1)
        }
    }

    internal fun extractVkCallHash(link: String): String {
        val clean = link.trim()
        if (clean.isEmpty()) return ""
        val joinIndex = clean.indexOf("/call/join/")
        val tail = if (joinIndex >= 0) {
            clean.substring(joinIndex + "/call/join/".length)
        } else {
            clean.substringAfterLast('/')
        }
        return tail.substringBefore('?').substringBefore('#').trim('/')
    }

    internal fun validateOkApiUrl(
        rawUrl: String,
        fallbackUrl: String = DEFAULT_OK_API_URL,
        allowUnsafeUrlsForTest: Boolean = false,
    ): String? {
        val candidate = rawUrl.trim().ifEmpty { fallbackUrl }
        val parsed = runCatching { URI(candidate) }.getOrNull() ?: return null
        if (allowUnsafeUrlsForTest) {
            return if (parsed.scheme in listOf("http", "https") && !parsed.host.isNullOrBlank()) candidate else null
        }
        if (!parsed.scheme.equals("https", ignoreCase = true)) return null
        val host = parsed.host?.lowercase()?.trimEnd('.').orEmpty()
        val allowedHost = host == "api.ok.ru" || host == "okcdn.ru" || host.endsWith(".okcdn.ru")
        if (!allowedHost) return null
        val path = parsed.path.orEmpty()
        if (path.isNotEmpty() && path != "/" && path != "/fb.do") return null
        return candidate
    }

    private fun postFormJson(
        url: String,
        params: List<Pair<String, String>>,
        timeoutMs: Int,
        authorizationHeader: String? = null,
    ): Result<JSONObject> {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                useCaches = false
                if (!authorizationHeader.isNullOrBlank()) {
                    setRequestProperty("Authorization", authorizationHeader)
                }
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            }
            val body = params.joinToString("&") { (key, value) ->
                "${URLEncoder.encode(key, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}"
            }
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val stream = if (code >= 400) conn.errorStream else conn.inputStream
            val text = stream?.bufferedReader()?.readText().orEmpty()
            Result.success(JSONObject(text))
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    private fun <T> request(
        method: String,
        token: String,
        params: Map<String, String>,
        baseUrl: String = CsqttConstants.VkAutoHash.API_METHOD_BASE_URL,
        timeoutMs: Int = CALLS_START_TIMEOUT_MS,
        parse: (JSONObject) -> T,
    ): VkApiResult<T> {
        val formParams = params.entries.map { it.key to it.value } +
            ("v" to CsqttConstants.VkAutoHash.API_VERSION)
        val json = postFormJson(
            url = baseUrl + method,
            params = formParams,
            timeoutMs = timeoutMs,
            authorizationHeader = "Bearer $token",
        ).getOrElse {
            return VkApiResult.Failed(it.message ?: it.javaClass.simpleName)
        }
        val errorObj = json.optJSONObject("error")
        return if (errorObj != null) {
            VkApiResult.ApiError(
                code = errorObj.optInt("error_code", 1),
                message = errorObj.optString("error_msg"),
            )
        } else {
            VkApiResult.Ok(parse(json))
        }
    }
}
