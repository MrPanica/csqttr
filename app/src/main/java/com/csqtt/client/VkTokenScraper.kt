package com.csqtt.client

import androidx.core.net.toUri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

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

    suspend fun fetchUserProfile(accessToken: String): Result<Pair<String, String>> = withContext(Dispatchers.IO) {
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
            Result.success(id to fullName)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun scrapeWebToken(cookies: String, userAgent: String): Result<VkAuthPayload> = withContext(Dispatchers.IO) {
        try {
            val connection = (URL("https://login.vk.ru/?act=web_token").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                setRequestProperty("Cookie", cookies)
                setRequestProperty("User-Agent", userAgent)
                setRequestProperty("Origin", "https://vk.ru")
                setRequestProperty("Referer", "https://vk.ru/")
                connectTimeout = 15000
                readTimeout = 15000
            }
            connection.outputStream.use { out ->
                out.write("version=1&app_id=6287487".toByteArray(Charsets.UTF_8))
            }
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                return@withContext Result.failure(IllegalStateException("HTTP $code from web_token"))
            }
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            val json = org.json.JSONObject(body)
            val data = json.optJSONObject("data")
                ?: return@withContext Result.failure(IllegalStateException("web_token: missing data"))
            val token = data.optString("access_token", "").trim()
            if (token.isBlank()) {
                return@withContext Result.failure(IllegalStateException("web_token: empty access_token"))
            }
            Result.success(
                VkAuthPayload(
                    token = token,
                    userId = data.optLong("user_id", 0L).takeIf { it > 0L }?.toString().orEmpty(),
                    expiresIn = data.optLong("expires", 0L)
                )
            )
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun fetchUserProfile(accessToken: String): Result<Pair<String, String>> = withContext(Dispatchers.IO) {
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
            Result.success(id to fullName)
        } catch (t: Throwable) {
            Result.failure(t)
        }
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
