package com.csqtt.client

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class RussiaRulesStatus(
    val installed: Boolean,
    val domainsCount: Int,
    val cidrCount: Int,
    val updatedAt: String,
)

object RussiaRulesManager {
    private const val GEOSITE_URL =
        "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"
    private const val GEOIP_URL =
        "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat"

    private const val DOMAINS_FILE = "russia_geosite.txt"
    private const val GEOIP_FILE = "russia_geoip.txt"
    private const val PREFS_NAME = "russia_rules_meta"
    private const val KEY_DOMAINS_COUNT = "domains_count"
    private const val KEY_CIDR_COUNT = "cidr_count"
    private const val KEY_UPDATED_AT = "updated_at"

    private val EXTRA_RU_CATEGORIES = setOf(
        "CATEGORY-RU",
        "RU-AVAILABLE-ONLY-INSIDE",
        "CATEGORY-GOV-RU",
        "CATEGORY-BANK-RU",
        "CATEGORY-ECOMMERCE-RU",
        "CATEGORY-MEDIA-RU",
        "CATEGORY-ENTERTAINMENT-RU",
        "CATEGORY-TECH-MEDIA-RU",
        "CATEGORY-RETAIL-RU",
        "CATEGORY-TRAVEL-RU",
        "CATEGORY-EDUCATION-RU",
        "CATEGORY-MEDICINE-RU",
        "CATEGORY-AI-RU",
        "CATEGORY-BETTING-RU",
        "CATEGORY-FORUMS-RU",
        "SBER",
        "SBERBANK",
        "TBANK-RU",
        "YANDEX",
        "VK",
        "MAILRU",
        "MAILRU-GROUP",
        "OZON",
        "WILDBERRIES",
        "AVITO",
        "AUTORU",
        "RUTUBE",
        "MTS-RU",
        "T2-RU",
        "REGRU",
        "NIC-RU",
        "TLD-RU",
        "OVERCLOCKERS-RU",
        "MYOFFICE-RU",
        "IDECO-RU",
    )

    fun domainsFile(context: Context): File = File(context.filesDir, DOMAINS_FILE)
    fun geoipFile(context: Context): File = File(context.filesDir, GEOIP_FILE)

    fun getStatus(context: Context): RussiaRulesStatus {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val dFile = domainsFile(context)
        val iFile = geoipFile(context)
        val installed = dFile.exists() && dFile.length() > 0 && iFile.exists() && iFile.length() > 0
        return RussiaRulesStatus(
            installed = installed,
            domainsCount = if (installed) prefs.getInt(KEY_DOMAINS_COUNT, 0) else 0,
            cidrCount = if (installed) prefs.getInt(KEY_CIDR_COUNT, 0) else 0,
            updatedAt = if (installed) prefs.getString(KEY_UPDATED_AT, "").orEmpty() else "",
        )
    }

    suspend fun updateFromGitHub(
        context: Context,
        onProgress: (String) -> Unit = {},
    ): Result<RussiaRulesStatus> = withContext(Dispatchers.IO) {
        val cacheGeoSite = File(context.cacheDir, "tmp_geosite.dat")
        val cacheGeoIp = File(context.cacheDir, "tmp_geoip.dat")
        try {
            onProgress("Скачивание geoip.dat...")
            downloadFile(GEOIP_URL, cacheGeoIp)
            onProgress("Обработка geoip.dat...")
            val cidrs = parseGeoIpRu(cacheGeoIp)
            if (cidrs.isEmpty()) {
                return@withContext Result.failure(IllegalStateException("Не найдена категория RU в geoip.dat"))
            }

            onProgress("Скачивание geosite.dat...")
            downloadFile(GEOSITE_URL, cacheGeoSite)
            onProgress("Обработка geosite.dat...")
            val domains = parseGeoSiteRu(cacheGeoSite)
            if (domains.isEmpty()) {
                return@withContext Result.failure(IllegalStateException("Не найдены домены РФ в geosite.dat"))
            }

            val dTmp = File(context.filesDir, "$DOMAINS_FILE.tmp")
            dTmp.bufferedWriter().use { out ->
                for (d in domains) {
                    out.write(d)
                    out.newLine()
                }
            }
            dTmp.renameTo(domainsFile(context))

            val iTmp = File(context.filesDir, "$GEOIP_FILE.tmp")
            iTmp.bufferedWriter().use { out ->
                for (c in cidrs) {
                    out.write(c)
                    out.newLine()
                }
            }
            iTmp.renameTo(geoipFile(context))

            val stamp = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date())
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
                .putInt(KEY_DOMAINS_COUNT, domains.size)
                .putInt(KEY_CIDR_COUNT, cidrs.size)
                .putString(KEY_UPDATED_AT, stamp)
                .apply()

            Result.success(
                RussiaRulesStatus(
                    installed = true,
                    domainsCount = domains.size,
                    cidrCount = cidrs.size,
                    updatedAt = stamp,
                ),
            )
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            runCatching { cacheGeoSite.delete() }
            runCatching { cacheGeoIp.delete() }
        }
    }

    private fun isTargetRuCategory(code: String): Boolean {
        val upper = code.uppercase(Locale.US)
        if (upper.contains("BLOCKED")) return false
        return EXTRA_RU_CATEGORIES.contains(upper) || upper.endsWith("-RU")
    }

    private fun downloadFile(urlStr: String, dest: File) {
        var currentUrl = urlStr
        for (hop in 0..5) {
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 20000
                readTimeout = 60000
                setRequestProperty("User-Agent", "csqtt-android")
            }
            val code = conn.responseCode
            if (code in 301..308) {
                val loc = conn.getHeaderField("Location") ?: error("Empty redirect")
                conn.disconnect()
                currentUrl = loc
                continue
            }
            if (code != HttpURLConnection.HTTP_OK) {
                conn.disconnect()
                error("HTTP $code while downloading $urlStr")
            }
            conn.inputStream.use { input ->
                dest.outputStream().use { output ->
                    input.copyTo(output, bufferSize = 64 * 1024)
                }
            }
            conn.disconnect()
            return
        }
        error("Too many redirects for $urlStr")
    }

    private fun parseGeoSiteRu(file: File): List<String> {
        val result = LinkedHashSet<String>(4096)
        BufferedInputStream(FileInputStream(file), 64 * 1024).use { input ->
            while (true) {
                val tag = readVarint(input) ?: break
                val field = (tag ushr 3).toInt()
                val wt = (tag and 7).toInt()
                if (field == 1 && wt == 2) {
                    val len = (readVarint(input) ?: break).toInt()
                    val entryBytes = readExact(input, len) ?: break
                    extractGeoSiteEntry(entryBytes, result)
                } else {
                    skipField(input, wt)
                }
            }
        }
        return result.toList()
    }

    private fun extractGeoSiteEntry(buf: ByteArray, out: MutableSet<String>) {
        var pos = 0
        var code = ""
        val domainSlices = ArrayList<Pair<Int, Int>>()
        while (pos < buf.size) {
            val (tag, nextPos) = readVarintFromBytes(buf, pos)
            pos = nextPos
            val fn = (tag ushr 3).toInt()
            val wt = (tag and 7).toInt()
            when (wt) {
                2 -> {
                    val (lenLong, p2) = readVarintFromBytes(buf, pos)
                    val len = lenLong.toInt()
                    pos = p2
                    if (fn == 1) {
                        code = String(buf, pos, len, Charsets.UTF_8)
                    } else if (fn == 2) {
                        domainSlices.add(pos to (pos + len))
                    }
                    pos += len
                }
                0 -> {
                    val (_, p2) = readVarintFromBytes(buf, pos)
                    pos = p2
                }
                5 -> pos += 4
                1 -> pos += 8
                else -> return
            }
        }
        if (!isTargetRuCategory(code)) return
        for ((start, end) in domainSlices) {
            parseDomainMessage(buf, start, end)?.let { d ->
                if (d.isNotEmpty()) out.add(d)
            }
        }
    }

    private fun parseDomainMessage(buf: ByteArray, start: Int, end: Int): String? {
        var pos = start
        var domainType = 0
        var value = ""
        while (pos < end) {
            val (tag, nextPos) = readVarintFromBytes(buf, pos)
            pos = nextPos
            val fn = (tag ushr 3).toInt()
            val wt = (tag and 7).toInt()
            when (wt) {
                0 -> {
                    val (v, p2) = readVarintFromBytes(buf, pos)
                    pos = p2
                    if (fn == 1) domainType = v.toInt()
                }
                2 -> {
                    val (lenLong, p2) = readVarintFromBytes(buf, pos)
                    val len = lenLong.toInt()
                    pos = p2
                    if (fn == 2) value = String(buf, pos, len, Charsets.UTF_8)
                    pos += len
                }
                5 -> pos += 4
                1 -> pos += 8
                else -> return null
            }
        }
        // type 2 = RootDomain, type 3 = FullDomain (skip regex=1)
        if (domainType == 1) return null
        val normalized = value.trim().trimStart('.').trimEnd('.').lowercase(Locale.US)
        return normalized.takeIf { it.contains('.') && !it.contains('*') && !it.contains('/') }
    }

    private fun parseGeoIpRu(file: File): List<String> {
        val result = ArrayList<String>(14000)
        BufferedInputStream(FileInputStream(file), 64 * 1024).use { input ->
            while (true) {
                val tag = readVarint(input) ?: break
                val field = (tag ushr 3).toInt()
                val wt = (tag and 7).toInt()
                if (field == 1 && wt == 2) {
                    val len = (readVarint(input) ?: break).toInt()
                    val entryBytes = readExact(input, len) ?: break
                    extractGeoIpRuEntry(entryBytes, result)
                } else {
                    skipField(input, wt)
                }
            }
        }
        return result
    }

    private fun extractGeoIpRuEntry(buf: ByteArray, out: MutableList<String>) {
        var pos = 0
        var code = ""
        val cidrSlices = ArrayList<Pair<Int, Int>>()
        while (pos < buf.size) {
            val (tag, nextPos) = readVarintFromBytes(buf, pos)
            pos = nextPos
            val fn = (tag ushr 3).toInt()
            val wt = (tag and 7).toInt()
            when (wt) {
                2 -> {
                    val (lenLong, p2) = readVarintFromBytes(buf, pos)
                    val len = lenLong.toInt()
                    pos = p2
                    if (fn == 1) {
                        code = String(buf, pos, len, Charsets.UTF_8)
                    } else if (fn == 2) {
                        cidrSlices.add(pos to (pos + len))
                    }
                    pos += len
                }
                0 -> {
                    val (_, p2) = readVarintFromBytes(buf, pos)
                    pos = p2
                }
                5 -> pos += 4
                1 -> pos += 8
                else -> return
            }
        }
        if (!code.equals("RU", ignoreCase = true)) return
        for ((start, end) in cidrSlices) {
            parseCidrIpv4(buf, start, end)?.let { out.add(it) }
        }
    }

    private fun parseCidrIpv4(buf: ByteArray, start: Int, end: Int): String? {
        var pos = start
        var ipBytes: ByteArray? = null
        var prefix = 32
        while (pos < end) {
            val (tag, nextPos) = readVarintFromBytes(buf, pos)
            pos = nextPos
            val fn = (tag ushr 3).toInt()
            val wt = (tag and 7).toInt()
            when (wt) {
                2 -> {
                    val (lenLong, p2) = readVarintFromBytes(buf, pos)
                    val len = lenLong.toInt()
                    pos = p2
                    if (fn == 1 && len == 4) {
                        ipBytes = buf.copyOfRange(pos, pos + 4)
                    }
                    pos += len
                }
                0 -> {
                    val (v, p2) = readVarintFromBytes(buf, pos)
                    pos = p2
                    if (fn == 2) prefix = v.toInt()
                }
                5 -> pos += 4
                1 -> pos += 8
                else -> return null
            }
        }
        val ip = ipBytes ?: return null
        if (prefix !in 0..32) return null
        return "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}/$prefix"
    }

    private fun readVarint(input: InputStream): Long? {
        var result = 0L
        var shift = 0
        while (shift < 64) {
            val b = input.read()
            if (b < 0) return if (shift == 0) null else error("Unexpected EOF in varint")
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) return result
            shift += 7
        }
        error("Varint overflow")
    }

    private fun readVarintFromBytes(buf: ByteArray, start: Int): Pair<Long, Int> {
        var pos = start
        var result = 0L
        var shift = 0
        while (pos < buf.size && shift < 64) {
            val b = buf[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) return result to pos
            shift += 7
        }
        return result to pos
    }

    private fun readExact(input: InputStream, len: Int): ByteArray? {
        val out = ByteArray(len)
        var read = 0
        while (read < len) {
            val n = input.read(out, read, len - read)
            if (n < 0) return null
            read += n
        }
        return out
    }

    private fun skipField(input: InputStream, wt: Int) {
        when (wt) {
            0 -> readVarint(input)
            1 -> readExact(input, 8)
            2 -> {
                val len = (readVarint(input) ?: return).toInt()
                readExact(input, len)
            }
            5 -> readExact(input, 4)
        }
    }
}
