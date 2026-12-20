package com.csqtt.client

import java.net.URI

internal val VK_AUTH_COOKIE_ORIGINS = listOf(
    "https://vk.com/", "https://vk.ru/", "https://id.vk.com/", "https://id.vk.ru/",
    "https://login.vk.com/", "https://login.vk.ru/", "https://m.vk.com/", "https://m.vk.ru/",
)

internal fun vkCookieDeletionHeaders(origin: String, cookies: String?): List<String> {
    val host = runCatching { URI(origin).host }.getOrNull() ?: return emptyList()
    val root = listOf("vk.com", "vk.ru").firstOrNull { host == it || host.endsWith(".$it") }
        ?: return emptyList()
    val domains = generateSequence(host) { it.substringAfter('.', "").takeIf { part -> part.isNotEmpty() } }
        .takeWhile { it == root || it.endsWith(".$root") }.toList()
    return cookies.orEmpty().split(';').map { it.substringBefore('=').trim() }
        .filter { name -> name.isNotEmpty() && name.all { it.isLetterOrDigit() || it in "_-.!#$%&'*+^`|~" } }
        .distinct().flatMap { name ->
            val expired = "$name=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; Secure"
            listOf(expired) + domains.map { "$expired; Domain=$it" }
        }
}

internal fun mergeVkCookieStrings(vararg cookieStrings: String): String {
    val merged = linkedMapOf<String, String>()
    cookieStrings.forEach { raw ->
        raw.split(';').forEach { part ->
            val trimmed = part.trim()
            if (trimmed.isEmpty()) return@forEach
            val eq = trimmed.indexOf('=')
            if (eq <= 0) return@forEach
            val name = trimmed.substring(0, eq).trim()
            val value = trimmed.substring(eq + 1).trim()
            if (name.isNotEmpty() && value.isNotEmpty()) {
                merged[name] = value
            }
        }
    }
    return merged.entries.joinToString("; ") { "${it.key}=${it.value}" }
}

internal fun hasVkSessionCookie(cookies: String): Boolean {
    if (cookies.isBlank()) return false
    return cookies.split(';').any { part ->
        val trimmed = part.trim()
        val eq = trimmed.indexOf('=')
        if (eq <= 0) return@any false
        val name = trimmed.substring(0, eq).trim()
        val value = trimmed.substring(eq + 1).trim()
        value.isNotEmpty() && (name == "remixsid" || name == "remixsid6")
    }
}

internal fun computeVkTokenExpiresAtMs(
    expiresInOrTimestamp: Long,
    nowMs: Long = System.currentTimeMillis(),
): Long {
    if (expiresInOrTimestamp <= 0L) return 0L
    // login.vk.ru/?act=web_token returns Unix epoch seconds (~1.7e9), while OAuth returns relative seconds.
    return if (expiresInOrTimestamp > 1_000_000_000L) {
        expiresInOrTimestamp * 1_000L
    } else {
        nowMs + expiresInOrTimestamp * 1_000L
    }
}

internal fun isVkTokenExpiredOrExpiring(
    expiresAtMs: Long,
    nowMs: Long = System.currentTimeMillis(),
    refreshMarginMs: Long = 5 * 60_000L,
): Boolean = expiresAtMs > 0L && nowMs + refreshMarginMs >= expiresAtMs
