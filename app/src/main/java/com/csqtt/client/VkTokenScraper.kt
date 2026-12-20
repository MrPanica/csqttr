package com.csqtt.client

import android.content.Context
import android.webkit.WebSettings
import androidx.core.net.toUri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

internal class VkSessionExpiredException(message: String) : IllegalStateException(message)

internal sealed class VkTokenRefreshOutcome {
    data class Refreshed(val token: String, val payload: VkAuthPayload) : VkTokenRefreshOutcome()
    data class TransientFailure(val reason: String) : VkTokenRefreshOutcome()
    data class SessionExpired(val reason: String) : VkTokenRefreshOutcome()
}

internal data class VkUserProfile(
    val userId: String,
    val fullName: String,
)

internal object VkTokenScraper {
    suspend fun scrape(cookies: String, userAgent: String): Result<VkAuthPayload> = withContext(Dispatchers.IO) {
        var endpoint = "https://oauth.vk.com/authorize?client_id=7793118&display=mobile&redirect_uri=https%3A%2F%2Foauth.vk.ru%2Fblank.html&response_type=token&scope=1073737727&v=5.199&revoke=1"
        
        val jsLocationRegex = Regex("location\\.href\\s*=\\s*[\"']([^\"']+)[\"']")
        val oauthGrantRegex = Regex("(https://login\\.vk\\.(?:com|ru)/\\?act=grant_access[^\"'\\s<]+)")

        var hopsRemaining = CsqttConstants.VkAutoHash.MAX_OAUTH_HOPS
        
        try {
            while (hopsRemaining-- > 0) {
                val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "GET"
                    setRequestProperty("Cookie", cookies)
                    setRequestProperty("User-Agent", userAgent)
                    setRequestProperty("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                    connectTimeout = 15000
                    readTimeout = 15000
                }

                val code = connection.responseCode

                if (code == HttpURLConnection.HTTP_MOVED_TEMP || code == HttpURLConnection.HTTP_MOVED_PERM || code == HttpURLConnection.HTTP_SEE_OTHER) {
                    val nextLocation = connection.getHeaderField("Location") ?: break
                    val payload = parseFragment(nextLocation)
                    if (payload != null) return@withContext Result.success(payload)
                    endpoint = nextLocation
                    continue
                }

                if (code == HttpURLConnection.HTTP_OK) {
                    val htmlContent = connection.inputStream.bufferedReader().use { it.readText() }

                    val matchJs = jsLocationRegex.find(htmlContent)
                    if (matchJs != null) {
                        val scriptTarget = matchJs.groupValues[1]
                        val payload = parseFragment(scriptTarget)
                        if (payload != null) return@withContext Result.success(payload)
                        endpoint = scriptTarget
                        continue
                    }

                    val matchGrant = oauthGrantRegex.find(htmlContent)
                    if (matchGrant != null) {
                        endpoint = matchGrant.groupValues[1].replace("&amp;", "&")
                        continue
                    }
                    
                    return@withContext Result.failure(IllegalStateException("No redirection found in HTML output"))
                }
                
                break
            }
            Result.failure(IllegalStateException("Too many redirects: max hops exceeded"))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun fetchUserProfile(accessToken: String): Result<VkUserProfile> = withContext(Dispatchers.IO) {
        val token = accessToken.trim()
        if (token.isBlank()) {
            return@withContext Result.failure(IllegalArgumentException("Empty token"))
        }
        try {
            val connection = (URL("https://api.vk.ru/method/users.get").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                connectTimeout = 10000
                readTimeout = 10000
            }
            val bodyStr = "v=5.199&access_token=${java.net.URLEncoder.encode(token, "UTF-8")}"
            connection.outputStream.use { out ->
                out.write(bodyStr.toByteArray(Charsets.UTF_8))
            }
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                return@withContext Result.failure(IllegalStateException("HTTP $code from users.get"))
            }
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            val json = org.json.JSONObject(body)
            val respArr = json.optJSONArray("response")
                ?: return@withContext Result.failure(IllegalStateException("users.get: missing response"))
            if (respArr.length() == 0) {
                return@withContext Result.failure(IllegalStateException("users.get: empty response"))
            }
            val user = respArr.getJSONObject(0)
            val id = user.optLong("id", 0L).takeIf { it > 0L }?.toString().orEmpty()
            val fullName = listOf(
                user.optString("first_name", "").trim(),
                user.optString("last_name", "").trim(),
            ).filter { it.isNotEmpty() }.joinToString(" ")
            if (fullName.isBlank() && id.isBlank()) {
                return@withContext Result.failure(IllegalStateException("users.get: empty profile"))
            }
            Result.success(VkUserProfile(userId = id, fullName = fullName))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private val webTokenEndpoints = listOf(
        "https://login.vk.ru/?act=web_token" to "https://vk.ru",
        "https://login.vk.com/?act=web_token" to "https://vk.com",
    )

    internal const val DEFAULT_VK_USER_AGENT =
        "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"

    suspend fun scrapeWebToken(cookies: String, userAgent: String): Result<VkAuthPayload> =
        scrapeWebTokenAtEndpoints(cookies, userAgent, webTokenEndpoints)

    internal suspend fun scrapeWebTokenAtEndpoints(
        cookies: String,
        userAgent: String,
        endpoints: List<Pair<String, String>>,
    ): Result<VkAuthPayload> = withContext(Dispatchers.IO) {
        var lastError: Throwable = IllegalStateException("web_token: no endpoints configured")
        for ((endpoint, origin) in endpoints) {
            try {
                val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                    setRequestProperty("Cookie", cookies)
                    setRequestProperty("User-Agent", userAgent)
                    setRequestProperty("Origin", origin)
                    setRequestProperty("Referer", "$origin/")
                    connectTimeout = 15000
                    readTimeout = 15000
                }
                connection.outputStream.use { out ->
                    out.write("version=1&app_id=6287487".toByteArray(Charsets.UTF_8))
                }
                val code = connection.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    connection.disconnect()
                    lastError = IllegalStateException("HTTP $code from web_token")
                    continue
                }
                val body = connection.inputStream.bufferedReader().use { it.readText() }
                connection.disconnect()
                val json = org.json.JSONObject(body)
                val data = json.optJSONObject("data")
                val token = data?.optString("access_token", "").orEmpty().trim()
                if (token.isBlank()) {
                    lastError = VkSessionExpiredException(
                        if (data == null) "web_token: missing data" else "web_token: empty access_token"
                    )
                    continue
                }
                return@withContext Result.success(
                    VkAuthPayload(
                        token = token,
                        userId = data?.optLong("user_id", 0L)?.takeIf { it > 0L }?.toString().orEmpty(),
                        expiresIn = data?.optLong("expires", 0L) ?: 0L,
                        cookies = cookies,
                    )
                )
            } catch (t: Throwable) {
                lastError = t
            }
        }
        Result.failure(lastError)
    }

    suspend fun refreshWithCookies(
        cookies: String,
        userAgent: String = DEFAULT_VK_USER_AGENT,
    ): Result<VkAuthPayload> {
        val cleanCookies = cookies.trim()
        if (!hasVkSessionCookie(cleanCookies)) {
            return Result.failure(VkSessionExpiredException("Сессия VK отсутствует"))
        }
        val oauthResult = scrape(cleanCookies, userAgent)
        if (oauthResult.isSuccess) {
            return oauthResult.map { it.copy(cookies = it.cookies.ifBlank { cleanCookies }) }
        }
        return scrapeWebToken(cleanCookies, userAgent).map { it.copy(cookies = it.cookies.ifBlank { cleanCookies }) }
    }

    private fun parseFragment(urlStr: String): VkAuthPayload? {
        if (!urlStr.contains("access_token=")) return null
        
        val fragmentPart = try {
            urlStr.toUri().encodedFragment ?: urlStr.substringAfter("#", "").ifEmpty { urlStr.substringAfter("?", "") }
        } catch (e: Exception) {
            urlStr.substringAfter("#", "").ifEmpty { urlStr.substringAfter("?", "") }
        }

        val params = fragmentPart.split("&").associate { 
            val parts = it.split("=", limit = 2)
            parts[0] to parts.getOrElse(1) { "" }
        }

        val tokenVal = params["access_token"]
        if (!tokenVal.isNullOrBlank()) {
            return VkAuthPayload(
                token = tokenVal,
                userId = params["user_id"].orEmpty(),
                expiresIn = params["expires_in"]?.toLongOrNull() ?: 0L
            )
        }
        return null
    }
}

internal object VkTokenRefresher {
    private val refreshMutex = Mutex()

    suspend fun resolveActiveToken(
        context: Context,
        store: SettingsStore,
        tokenOverride: String? = null,
        tokenFromLink: Boolean = false,
        fallbackToken: String = "",
    ): String {
        if (tokenFromLink) return tokenOverride.orEmpty().trim()
        if (!tokenOverride.isNullOrBlank()) return tokenOverride.trim()
        val storedToken = store.vkAccessToken.first().trim().ifBlank { fallbackToken.trim() }
        val expiresAtMs = store.vkAccountTokenExpiresAtMs.first()
        val needsRefresh = storedToken.isBlank() || isVkTokenExpiredOrExpiring(expiresAtMs)
        if (!needsRefresh) return storedToken
        return when (val outcome = tryRefresh(context, store, failedToken = storedToken)) {
            is VkTokenRefreshOutcome.Refreshed -> outcome.token
            is VkTokenRefreshOutcome.TransientFailure,
            is VkTokenRefreshOutcome.SessionExpired -> storedToken
        }
    }

    suspend fun tryRefresh(
        context: Context,
        store: SettingsStore,
        failedToken: String? = null,
    ): VkTokenRefreshOutcome {
        val userAgent = runCatching { WebSettings.getDefaultUserAgent(context) }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: VkTokenScraper.DEFAULT_VK_USER_AGENT
        return tryRefreshWith(
            failedToken = failedToken,
            readCurrentToken = { store.vkAccessToken.first().trim() },
            readCurrentExpiresAtMs = { store.vkAccountTokenExpiresAtMs.first() },
            readCookies = {
                mergeVkCookieStrings(
                    store.vkAccountCookies.first(),
                    VkAuthWebViewManager.collectVkAuthCookies(),
                )
            },
            refreshFromCookies = { cookies -> VkTokenScraper.refreshWithCookies(cookies, userAgent) },
            persistRefreshedToken = { payload, cookies ->
                store.saveRefreshedVkAccessToken(
                    token = payload.token,
                    userId = payload.userId,
                    cookies = cookies,
                    expiresInSec = payload.expiresIn,
                )
            },
        )
    }

    internal suspend fun tryRefreshWith(
        failedToken: String? = null,
        readCurrentToken: suspend () -> String,
        readCurrentExpiresAtMs: suspend () -> Long,
        readCookies: suspend () -> String,
        refreshFromCookies: suspend (String) -> Result<VkAuthPayload>,
        persistRefreshedToken: suspend (VkAuthPayload, String) -> Unit,
        nowMs: () -> Long = System::currentTimeMillis,
    ): VkTokenRefreshOutcome = refreshMutex.withLock {
        val currentToken = readCurrentToken().trim()
        val currentExpiresAt = readCurrentExpiresAtMs()
        if (
            currentToken.isNotBlank() &&
            !failedToken.isNullOrBlank() &&
            currentToken != failedToken.trim() &&
            !isVkTokenExpiredOrExpiring(currentExpiresAt, nowMs = nowMs())
        ) {
            return@withLock VkTokenRefreshOutcome.Refreshed(
                token = currentToken,
                payload = VkAuthPayload(token = currentToken, userId = "", expiresIn = 0L),
            )
        }

        val cookies = readCookies().trim()
        if (!hasVkSessionCookie(cookies)) {
            return@withLock VkTokenRefreshOutcome.SessionExpired("Сохранённая сессия VK отсутствует")
        }

        val refreshed = refreshFromCookies(cookies)
        return@withLock refreshed.fold(
            onSuccess = { payload ->
                val cleanToken = payload.token.trim()
                if (cleanToken.isBlank()) {
                    VkTokenRefreshOutcome.SessionExpired("VK вернул пустой токен")
                } else {
                    val effectiveCookies = payload.cookies.ifBlank { cookies }
                    persistRefreshedToken(payload.copy(token = cleanToken, cookies = effectiveCookies), effectiveCookies)
                    VkTokenRefreshOutcome.Refreshed(
                        token = cleanToken,
                        payload = payload.copy(token = cleanToken, cookies = effectiveCookies),
                    )
                }
            },
            onFailure = { error ->
                if (error is VkSessionExpiredException) {
                    VkTokenRefreshOutcome.SessionExpired(error.message ?: "Сессия VK истекла")
                } else {
                    VkTokenRefreshOutcome.TransientFailure(error.message ?: error.javaClass.simpleName)
                }
            },
        )
    }
}
