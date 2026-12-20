package com.csqtt.client

import android.content.Context
import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList

object VkAutoCallsManager {
    data class StartResult(
        val hashes: String,
        val requestedCalls: Int,
        val createdCalls: Int,
        val effectiveToken: String = "",
    ) {
        val needsWorkerRedistribution: Boolean
            get() = createdCalls < requestedCalls
    }

    private data class ActiveCall(
        val callId: String,
        val hashKey: String,
        val okApiUrl: String = "",
        val okSessionKey: String = "",
    )
    private data class PendingLog(val key: String, val message: String, val priority: Int, val isError: Boolean)

    private val activeCalls = CopyOnWriteArrayList<ActiveCall>()
    private val pendingLogs = ArrayList<PendingLog>()
    private val pendingLogsLock = Any()

    @Volatile
    private var activeToken: String? = null

    fun hasActiveCalls(): Boolean = activeCalls.isNotEmpty()

    fun callCountForWorkers(workers: Int): Int {
        return (1..CsqttConstants.Tunnel.MAX_VK_HASHES).firstOrNull {
            workers <= WorkerCountPolicy.maximumForHashes(it)
        } ?: CsqttConstants.Tunnel.MAX_VK_HASHES
    }

    internal fun requestDelayForCallCount(callCount: Int): Long =
        if (callCount <= 4) {
            CsqttConstants.VkAutoHash.AUTO_CALL_SMALL_DELAY_MS
        } else {
            CsqttConstants.VkAutoHash.AUTO_CALL_LARGE_DELAY_MS
        }

    suspend fun startAutoCalls(
        context: Context,
        token: String,
        workers: Int,
        clearStoredTokenOnInvalid: Boolean = true,
    ): StartResult? {
        val initialToken = token.trim().ifBlank {
            if (clearStoredTokenOnInvalid) {
                VkTokenRefresher.resolveActiveToken(context, SettingsStore(context))
            } else {
                ""
            }
        }
        if (initialToken.isBlank()) return null

        synchronized(pendingLogsLock) { pendingLogs.clear() }
        activeCalls.clear()

        val count = callCountForWorkers(workers)
        val requestDelayMs = requestDelayForCallCount(count)
        val requestPacer = VkRequestPacer(
            requestDelayMs,
            SystemClock::elapsedRealtime,
            { waitMs -> delay(waitMs) },
        )
        var currentToken = initialToken

        val outcome = executeAutoCallLoop(
            initialToken = initialToken,
            count = count,
            canRefreshToken = clearStoredTokenOnInvalid,
            startCall = { tok, preferOk ->
                runVkCallAttempts {
                    requestPacer.awaitRequestSlot()
                    withContext(Dispatchers.IO) { VkApi.startCall(tok, preferOkCdn = preferOk) }
                }
            },
            refreshToken = { failed ->
                VkTokenRefresher.tryRefresh(context, SettingsStore(context), failedToken = failed)
            },
            clearStoredToken = {
                runCatching { SettingsStore(context).clearVkAccessToken() }
            },
            onCallCreated = { tok, call ->
                currentToken = tok
                activeToken = tok
                activeCalls.add(
                    ActiveCall(
                        callId = call.callId,
                        hashKey = sha256Hex(call.hash),
                        okApiUrl = call.okApiUrl,
                        okSessionKey = call.okSessionKey,
                    )
                )
            },
            onLog = ::log,
        )
        if (outcome == null) {
            val remainingCalls = ArrayList(activeCalls).also { activeCalls.clear() }
            if (remainingCalls.isNotEmpty()) {
                finishCalls(remainingCalls, currentToken, logResults = false)
            }
            activeToken = null
            return null
        }
        return outcome
    }

    internal suspend fun executeAutoCallLoop(
        initialToken: String,
        count: Int,
        canRefreshToken: Boolean,
        startCall: suspend (token: String, preferOkCdn: Boolean) -> VkApiResult<VkApi.StartedCall>,
        refreshToken: suspend (failedToken: String) -> VkTokenRefreshOutcome,
        clearStoredToken: suspend () -> Unit,
        onCallCreated: (token: String, call: VkApi.StartedCall) -> Unit,
        onLog: (key: String, message: String, priority: Int, isError: Boolean) -> Unit,
    ): StartResult? {
        var currentToken = initialToken
        var preferOkCdn = false
        var refreshAttempted = false
        val hashes = ArrayList<String>(count)
        var completedSlots = 0

        while (completedSlots < count) {
            when (val result = startCall(currentToken, preferOkCdn)) {
                is VkApiResult.Ok -> {
                    completedSlots++
                    val call = result.value
                    if (call.okSessionKey.isNotBlank()) preferOkCdn = true
                    onCallCreated(currentToken, call)
                    hashes.add(call.hash)
                    onLog(
                        "vk_call_created_progress",
                        "[OK] Звонок VK создан ✓",
                        16,
                        false,
                    )
                }

                is VkApiResult.ApiError -> {
                    if (VkApi.isTokenInvalid(result)) {
                        if (canRefreshToken && !refreshAttempted) {
                            refreshAttempted = true
                            onLog(
                                "vk_token_refreshing",
                                "[VK] Обновление токена VK через сохранённую сессию...",
                                35,
                                false,
                            )
                            when (val refreshOutcome = refreshToken(currentToken)) {
                                is VkTokenRefreshOutcome.Refreshed -> {
                                    currentToken = refreshOutcome.token
                                    onLog(
                                        "vk_token_refreshed",
                                        "[VK] Токен VK автоматически обновлён ✓",
                                        35,
                                        false,
                                    )
                                    continue
                                }

                                is VkTokenRefreshOutcome.TransientFailure -> {
                                    onLog(
                                        "vk_token_refresh_transient",
                                        "[ERR] Не удалось обновить токен VK: ${refreshOutcome.reason}",
                                        95,
                                        true,
                                    )
                                    return null
                                }

                                is VkTokenRefreshOutcome.SessionExpired -> {
                                    clearStoredToken()
                                    onLog(
                                        "vk_token_invalidated",
                                        "[ERR] Сессия VK истекла · войдите снова",
                                        95,
                                        true,
                                    )
                                    return null
                                }
                            }
                        }

                        if (canRefreshToken) {
                            clearStoredToken()
                        }
                        onLog(
                            "vk_auto_call_error",
                            "[ERR] Звонок VK не создан · код=${result.code} ${result.message}",
                            90,
                            true,
                        )
                        onLog(
                            "vk_token_invalidated",
                            if (canRefreshToken) {
                                "[ERR] Токен VK недействителен · войдите снова"
                            } else {
                                "[ERR] Токен VK из ссылки недействителен"
                            },
                            95,
                            true,
                        )
                        return null
                    }
                    completedSlots++
                    onLog(
                        "vk_auto_call_error",
                        "[ERR] Звонок VK не создан · код=${result.code} ${result.message}",
                        90,
                        true,
                    )
                }

                is VkApiResult.Failed -> {
                    completedSlots++
                    onLog(
                        "vk_auto_call_error",
                        "[ERR] Звонок VK не создан · ${result.reason}",
                        90,
                        true,
                    )
                }
            }
        }

        if (hashes.isNotEmpty() && hashes.size < count) {
            onLog(
                "vk_auto_call_partial",
                "[OK] Звонки VK ${hashes.size}/$count · потоки распределены",
                45,
                false,
            )
        }

        return if (hashes.isEmpty()) {
            null
        } else {
            StartResult(
                hashes = hashes.joinToString(","),
                requestedCalls = count,
                createdCalls = hashes.size,
                effectiveToken = currentToken,
            )
        }
    }

    fun replayPendingLogs() {
        val copy = synchronized(pendingLogsLock) {
            val snapshot = ArrayList(pendingLogs)
            pendingLogs.clear()
            snapshot
        }
        copy.forEach { entry ->
            TunnelManager.updateLog(entry.key, entry.message, entry.priority, entry.isError)
        }
    }

    fun finishActiveCalls() {
        if (activeCalls.isEmpty()) return
        val token = activeToken
        val calls = ArrayList(activeCalls)
        activeCalls.clear()
        activeToken = null
        if (token.isNullOrBlank()) return

        TunnelManager.scope.launch(Dispatchers.IO + NonCancellable) {
            withTimeoutOrNull(CsqttConstants.VkAutoHash.FINISH_CALLS_TIMEOUT_MS) {
                finishCalls(calls, token, logResults = true)
            }
        }
    }

    private suspend fun finishCalls(calls: List<ActiveCall>, token: String, logResults: Boolean) {
        val results = coroutineScope {
            val deferredResults = calls.mapIndexed { index, call ->
                async(Dispatchers.IO) {
                    index to VkApi.forceFinishCall(token, call.callId, call.okApiUrl, call.okSessionKey)
                }
            }
            deferredResults.awaitAll()
        }

        if (logResults) {
            for ((_, result) in results) {
                when (result) {
                    is VkApiResult.Ok<*> -> TunnelManager.updateLog(
                        "vk_auto_call_finished",
                        "[OK] Звонок VK завершён",
                        40,
                        false,
                    )

                    is VkApiResult.ApiError -> TunnelManager.updateLog(
                        "vk_auto_call_finish_error",
                        "[ERR] Звонок VK не завершён · код=${result.code}",
                        60,
                        false,
                    )

                    is VkApiResult.Failed -> TunnelManager.updateLog(
                        "vk_auto_call_finish_error",
                        "[ERR] Звонок VK не завершён · ${result.reason}",
                        60,
                        false,
                    )
                }
            }
        }
    }

    private fun log(key: String, message: String, priority: Int, isError: Boolean) {
        if (!TunnelManager.isLoggingEnabled) return
        TunnelManager.updateLog(key, message, priority, isError)
        synchronized(pendingLogsLock) {
            pendingLogs.add(PendingLog(key, message, priority, isError))
        }
    }

    private fun sha256Hex(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(Charsets.UTF_8))
        .joinToString("") { byte -> "%02x".format(byte) }
}
