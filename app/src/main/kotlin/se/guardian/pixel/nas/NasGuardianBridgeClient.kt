package se.guardian.pixel.nas

import android.annotation.SuppressLint
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import se.guardian.pixel.integrity.TitanKeystoreSealer
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.math.abs

data class NasBridgeConfig(
    val enabled: Boolean = false,
    val host: String = "192.168.1.203",
    val port: Int = 9448,
    val sharedKeyPlainOrSealed: String = "",
)

data class PcBridgeConfig(
    val enabled: Boolean = false,
    val host: String = "192.168.1.200",
    val port: Int = 9449,
    val useTls13: Boolean = true,
    val certPinSha256: String = "",
    val sharedKeyPlainOrSealed: String = "",
)

data class NasStatusSnapshot(
    val service: String,
    val version: String,
    val nasIp: String,
    val hardwareModel: String,
    val rknpuActive: Boolean,
    val ioReadMbS: Double,
    val ioPaused: Boolean,
    val quarantineCount: Int,
    val tvIsolationApplied: Boolean,
    val sambaReadonlyOk: Boolean,
    val ledgerOpenCount: Int,
    val lastScanMode: String,
)

data class PcSystemGuardianSnapshot(
    val service: String,
    val version: String,
    val generatedAt: String,
    val readinessPct: Double,
    val autonomousReady: Boolean,
    val cpuModel: String,
    val schedExtOps: String,
    val gpuTempC: Int?,
    val gpuBusyPct: Int?,
    val pamPasswordOnly: Boolean,
    val mitmOk: Boolean,
    val gatewayArpPermanent: Boolean,
    val dnsLocked: Boolean,
    val bloomDomains: Int,
    val escalationsCount: Int,
    val sentinelServiceState: String,
)

sealed interface NasBridgeResult<out T> {
    data class Success<T>(val data: T, val verifiedResponseHmac: Boolean) : NasBridgeResult<T>
    data class Error(val message: String) : NasBridgeResult<Nothing>
}

object NasConfigStore {
    private const val PREFS = "pixel_guardian_nas_prefs"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_HOST = "host"
    private const val KEY_PORT = "port"
    private const val KEY_SEALED_SECRET = "sealed_shared_key"

    private const val KEY_PC_ENABLED = "pc_enabled"
    private const val KEY_PC_HOST = "pc_host"
    private const val KEY_PC_PORT = "pc_port"
    private const val KEY_PC_TLS13 = "pc_tls13"
    private const val KEY_PC_PIN = "pc_cert_pin_sha256"
    private const val KEY_PC_SEALED_SECRET = "pc_sealed_shared_key"

    fun load(context: Context, sealer: TitanKeystoreSealer): NasBridgeConfig {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val sealed = p.getString(KEY_SEALED_SECRET, "").orEmpty()
        val decrypted = if (sealed.isNotEmpty()) sealer.decryptSecret(sealed) else ""
        return NasBridgeConfig(
            enabled = p.getBoolean(KEY_ENABLED, false),
            host = p.getString(KEY_HOST, "192.168.1.203") ?: "192.168.1.203",
            port = p.getInt(KEY_PORT, 9448),
            sharedKeyPlainOrSealed = decrypted,
        )
    }

    fun loadPcConfig(context: Context, sealer: TitanKeystoreSealer): PcBridgeConfig {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val sealed = p.getString(KEY_PC_SEALED_SECRET, "").orEmpty()
        val decrypted = if (sealed.isNotEmpty()) sealer.decryptSecret(sealed) else ""
        return PcBridgeConfig(
            enabled = p.getBoolean(KEY_PC_ENABLED, false),
            host = p.getString(KEY_PC_HOST, "192.168.1.200") ?: "192.168.1.200",
            port = p.getInt(KEY_PC_PORT, 9449),
            useTls13 = p.getBoolean(KEY_PC_TLS13, true),
            certPinSha256 = p.getString(KEY_PC_PIN, "").orEmpty(),
            sharedKeyPlainOrSealed = decrypted,
        )
    }

    fun save(
        context: Context,
        sealer: TitanKeystoreSealer,
        enabled: Boolean,
        host: String,
        port: Int,
        plainSharedKey: String?,
    ) {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val editor = p.edit()
            .putBoolean(KEY_ENABLED, enabled)
            .putString(KEY_HOST, host.trim().ifEmpty { "192.168.1.203" })
            .putInt(KEY_PORT, port.coerceIn(1, 65535))
        if (plainSharedKey != null) {
            val trimmed = plainSharedKey.trim()
            if (trimmed.isEmpty()) {
                editor.remove(KEY_SEALED_SECRET)
            } else {
                editor.putString(KEY_SEALED_SECRET, sealer.encryptSecret(trimmed))
            }
        }
        editor.apply()
    }

    fun savePcConfig(
        context: Context,
        sealer: TitanKeystoreSealer,
        enabled: Boolean,
        host: String,
        port: Int,
        useTls13: Boolean,
        certPinSha256: String,
        plainSharedKey: String?,
    ) {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val cleanPin = certPinSha256.trim().lowercase().replace(":", "")
        val editor = p.edit()
            .putBoolean(KEY_PC_ENABLED, enabled)
            .putString(KEY_PC_HOST, host.trim().ifEmpty { "192.168.1.200" })
            .putInt(KEY_PC_PORT, port.coerceIn(1, 65535))
            .putBoolean(KEY_PC_TLS13, useTls13)
            .putString(KEY_PC_PIN, cleanPin)
        if (plainSharedKey != null) {
            val trimmed = plainSharedKey.trim()
            if (trimmed.isEmpty()) {
                editor.remove(KEY_PC_SEALED_SECRET)
            } else {
                editor.putString(KEY_PC_SEALED_SECRET, sealer.encryptSecret(trimmed))
            }
        }
        editor.apply()
    }
}

/**
 * Mutual HMAC-SHA256 bridge client speaking:
 * - LAN / WireGuard-CGNAT HTTP (:9448) to existing ugreen-nas-guardian
 * - TLS 1.3 + SHA-256 Certificate Pin + Mutual HMAC-SHA256 (:9449) to System Guardian PC Bridge
 *   (safe over both Wi-Fi LAN and 5G cellular / WireGuard / Tailscale).
 */
object NasGuardianBridgeClient {

    private val random = SecureRandom()
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    fun parseSharedKey(raw: String): ByteArray {
        val trimmed = raw.trim()
        if (trimmed.length == 64 && trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return ByteArray(32) { i ->
                trimmed.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        }
        return trimmed.toByteArray(Charsets.UTF_8)
    }

    fun canonicalMessage(
        method: String,
        path: String,
        ts: String,
        nonce: String,
        body: ByteArray,
    ): ByteArray {
        val bodyHash = sha256Hex(body)
        return "$method\n$path\n$ts\n$nonce\n$bodyHash".toByteArray(Charsets.UTF_8)
    }

    fun signPayload(
        secretKey: ByteArray,
        method: String,
        path: String,
        body: ByteArray = ByteArray(0),
        ts: String? = null,
        nonce: String? = null,
    ): Map<String, String> {
        val tsStr = ts ?: (System.currentTimeMillis() / 1000L).toString()
        val nonceStr = nonce ?: generateHexNonce12()
        val msg = canonicalMessage(method, path, tsStr, nonceStr, body)
        val sig = hmacSha256Hex(secretKey, msg)
        return mapOf(
            "X-Guardian-Timestamp" to tsStr,
            "X-Guardian-Nonce" to nonceStr,
            "X-Guardian-Signature" to sig,
        )
    }

    fun verifyResponseSignature(
        secretKey: ByteArray,
        path: String,
        headers: Map<String, String>,
        body: ByteArray,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
        maxSkewSec: Long = 30L,
    ): Pair<Boolean, String> {
        val normalized = HashMap<String, String>(headers.size)
        for ((k, v) in headers) {
            normalized[k.lowercase()] = v
        }
        val tsStr = normalized["x-guardian-timestamp"]?.trim().orEmpty()
        val nonce = normalized["x-guardian-nonce"]?.trim().orEmpty()
        val sig = normalized["x-guardian-signature"]?.trim()?.lowercase().orEmpty()
        if (tsStr.isEmpty() || nonce.isEmpty() || sig.length != 64) {
            return false to "missing_response_hmac_headers"
        }
        val tsVal = tsStr.toLongOrNull() ?: return false to "invalid_response_timestamp"
        if (abs(nowEpochSec - tsVal) > maxSkewSec) {
            return false to "response_timestamp_skew"
        }
        val expected = hmacSha256Hex(secretKey, canonicalMessage("RESP", path, tsStr, nonce, body))
        val ok = MessageDigest.isEqual(
            expected.toByteArray(Charsets.US_ASCII),
            sig.toByteArray(Charsets.US_ASCII),
        )
        return if (ok) true to "ok" else false to "invalid_response_hmac"
    }

    fun isValidSha256Pin(pinHex: String): Boolean {
        val clean = pinHex.trim().lowercase().replace(":", "")
        return clean.length == 64 && clean.all { it in '0'..'9' || it in 'a'..'f' }
    }

    fun isAllowedLanHost(host: String): Boolean =
        isPrivateOrWireguardAddress(host)

    fun isAllowedRemoteHost(host: String, useTls: Boolean, certPinSha256: String): Boolean {
        val h = host.trim()
        if (h.isEmpty()) return false
        if (useTls) {
            // Over HTTPS with a strict 256-bit X.509 certificate pin + TLS 1.3 + mutual HMAC,
            // any reachable endpoint (5G/WireGuard/LAN) is cryptographically authenticated.
            return isValidSha256Pin(certPinSha256)
        }
        return isPrivateOrWireguardAddress(h)
    }

    internal fun isPrivateOrWireguardAddress(host: String): Boolean {
        val h = host.trim()
        if (h.isEmpty()) return false
        if (h == "localhost" || h == "127.0.0.1") return true
        return runCatching {
            val addr = InetAddress.getByName(h)
            if (addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress) {
                return@runCatching true
            }
            if (addr is Inet4Address) {
                val b0 = addr.address[0].toInt() and 0xFF
                val b1 = addr.address[1].toInt() and 0xFF
                // RFC1918 192.168.0.0/16 or WireGuard / Tailscale CGNAT 100.64.0.0/10
                return@runCatching (b0 == 192 && b1 == 168) || (b0 == 100 && b1 in 64..127)
            }
            false
        }.getOrDefault(false)
    }

    suspend fun fetchStatus(host: String, port: Int, rawKey: String): NasBridgeResult<NasStatusSnapshot> =
        withContext(Dispatchers.IO) {
            requestSignedJson("GET", host, port, "/v1/status", ByteArray(0), rawKey, useTls = false, certPinSha256 = "") { json ->
                parseStatusSnapshot(json)
            }
        }

    suspend fun triggerDeltaScan(
        host: String,
        port: Int,
        rawKey: String,
        mode: String = "delta",
    ): NasBridgeResult<NasStatusSnapshot> = withContext(Dispatchers.IO) {
        val body = """{"mode":"$mode","fix_media_permissions":true}""".toByteArray(Charsets.UTF_8)
        requestSignedJson("POST", host, port, "/v1/scan", body, rawKey, useTls = false, certPinSha256 = "") { json ->
            val statusObj = json.optJSONObject("status") ?: json
            parseStatusSnapshot(statusObj)
        }
    }

    suspend fun restoreQuarantineItem(
        host: String,
        port: Int,
        rawKey: String,
        itemId: String,
    ): NasBridgeResult<String> = withContext(Dispatchers.IO) {
        val escaped = JSONObject.quote(itemId)
        val body = """{"id":$escaped}""".toByteArray(Charsets.UTF_8)
        requestSignedJson("POST", host, port, "/v1/quarantine/restore", body, rawKey, useTls = false, certPinSha256 = "") { json ->
            if (json.optBoolean("ok", false)) "Återställd: $itemId" else json.optString("error", "Okänt fel")
        }
    }

    suspend fun fetchPcGuardianStatus(
        host: String,
        port: Int,
        rawKey: String,
        useTls13: Boolean,
        certPinSha256: String,
    ): NasBridgeResult<PcSystemGuardianSnapshot> = withContext(Dispatchers.IO) {
        requestSignedJson(
            method = "GET",
            host = host,
            port = port,
            path = "/v1/pc-status",
            body = ByteArray(0),
            rawKey = rawKey,
            useTls = useTls13,
            certPinSha256 = certPinSha256,
        ) { json ->
            parsePcStatusSnapshot(json)
        }
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    internal fun buildPinnedTls13SocketFactory(expectedSha256Hex: String): SSLSocketFactory {
        val cleanExpected = expectedSha256Hex.trim().lowercase().replace(":", "").toByteArray(Charsets.US_ASCII)
        val pinTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw java.security.cert.CertificateException("Saknar servercertifikat")
                val actualHex = sha256Hex(leaf.encoded).toByteArray(Charsets.US_ASCII)
                if (!MessageDigest.isEqual(actualHex, cleanExpected)) {
                    throw java.security.cert.CertificateException(
                        "Certifikat-pin matchar inte! Avbryter p.g.a. möjlig MITM.",
                    )
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val sslCtx = SSLContext.getInstance("TLSv1.3").apply {
            init(null, arrayOf<TrustManager>(pinTrustManager), SecureRandom())
        }
        val base = sslCtx.socketFactory
        return object : SSLSocketFactory() {
            private fun enforceTls13(s: Socket): Socket {
                if (s is SSLSocket) s.enabledProtocols = arrayOf("TLSv1.3")
                return s
            }
            override fun getDefaultCipherSuites() = base.defaultCipherSuites
            override fun getSupportedCipherSuites() = base.supportedCipherSuites
            override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean) =
                enforceTls13(base.createSocket(s, host, port, autoClose))
            override fun createSocket(host: String, port: Int) =
                enforceTls13(base.createSocket(host, port))
            override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int) =
                enforceTls13(base.createSocket(host, port, localHost, localPort))
            override fun createSocket(host: InetAddress, port: Int) =
                enforceTls13(base.createSocket(host, port))
            override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int) =
                enforceTls13(base.createSocket(address, port, localAddress, localPort))
        }
    }

    private fun <T> requestSignedJson(
        method: String,
        host: String,
        port: Int,
        path: String,
        body: ByteArray,
        rawKey: String,
        useTls: Boolean,
        certPinSha256: String,
        parser: (JSONObject) -> T,
    ): NasBridgeResult<T> {
        val secretKey = parseSharedKey(rawKey)
        if (secretKey.isEmpty()) {
            return NasBridgeResult.Error("Delad HMAC-nyckel saknas.")
        }
        if (useTls && !isValidSha256Pin(certPinSha256)) {
            return NasBridgeResult.Error("Ange 64-teckens SHA-256 certifikat-pin för 100 % säker TLS 1.3-brygga.")
        }
        if (!isAllowedRemoteHost(host, useTls, certPinSha256)) {
            return NasBridgeResult.Error("Endast RFC1918 LAN eller WireGuard/Tailscale (100.64.0.0/10) tillåts utan TLS-pin.")
        }

        var conn: HttpURLConnection? = null
        return try {
            val scheme = if (useTls) "https" else "http"
            val url = URL("$scheme://$host:$port$path")
            conn = (url.openConnection() as HttpURLConnection).apply {
                if (this is HttpsURLConnection && useTls) {
                    sslSocketFactory = buildPinnedTls13SocketFactory(certPinSha256)
                    // Cryptographic identity is already pinned to the exact 256-bit leaf X.509 hash above
                    hostnameVerifier = HostnameVerifier { _, _ -> true }
                }
                requestMethod = method
                connectTimeout = 4500
                readTimeout = 6500
                useCaches = false
                setRequestProperty("Accept", "application/json")
                val headers = signPayload(secretKey, method, path, body)
                for ((k, v) in headers) setRequestProperty(k, v)
                if (method == "POST") {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    outputStream.use { it.write(body) }
                }
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val respBytes = stream?.use { it.readBytes() } ?: ByteArray(0)

            val respHeaders = HashMap<String, String>()
            for ((k, vals) in conn.headerFields) {
                if (k != null && vals.isNotEmpty()) {
                    respHeaders[k] = vals.first()
                }
            }
            val (hmacOk, hmacReason) = verifyResponseSignature(secretKey, path, respHeaders, respBytes)

            val text = respBytes.toString(Charsets.UTF_8).trim()
            if (code !in 200..299) {
                val errDetail = runCatching { JSONObject(text).optString("error") }.getOrNull().orEmpty()
                return NasBridgeResult.Error("Bryggan svarade HTTP $code ($errDetail)")
            }
            if (!hmacOk) {
                return NasBridgeResult.Error("Svaret kunde inte HMAC-verifieras: $hmacReason")
            }

            val json = JSONObject(text)
            NasBridgeResult.Success(parser(json), verifiedResponseHmac = true)
        } catch (t: Throwable) {
            NasBridgeResult.Error("Kunde inte nå $host:$port (${t.message ?: t::class.simpleName})")
        } finally {
            conn?.disconnect()
        }
    }

    internal fun parseStatusSnapshot(json: JSONObject): NasStatusSnapshot {
        val hw = json.optJSONObject("hardware")
        val io = json.optJSONObject("io_guard")
        val tv = json.optJSONObject("tv_isolation")
        val samba = tv?.optJSONObject("samba_readonly")
        val ledger = json.optJSONObject("ledger")
        val lastScan = json.optJSONObject("last_scan")

        val hwModel = hw?.optString("dt_model")?.takeIf { it.isNotBlank() }
            ?: hw?.optString("model")?.takeIf { it.isNotBlank() }
            ?: "Rockchip RK3588C"
        val rknpuActive = hw?.optBoolean("rknpu_device_present", false) == true ||
            hw?.optBoolean("rknpu_available", false) == true
        val sambaOk = samba?.optBoolean("ok", false) == true ||
            samba?.optBoolean("readonly_ok", false) == true
        val ledgerOpen = ledger?.optJSONArray("active_incidents")?.length()
            ?: ledger?.optInt("open", 0)
            ?: 0

        return NasStatusSnapshot(
            service = json.optString("service", "ugreen-nas-guardian"),
            version = json.optString("version", "3.3.0"),
            nasIp = json.optString("nas_ip", "192.168.1.203"),
            hardwareModel = hwModel,
            rknpuActive = rknpuActive,
            ioReadMbS = io?.optDouble("read_mb_s", 0.0) ?: 0.0,
            ioPaused = io?.optBoolean("paused", false) == true,
            quarantineCount = json.optInt("quarantine_count", 0),
            tvIsolationApplied = tv?.optBoolean("nftables_applied", false) == true,
            sambaReadonlyOk = sambaOk,
            ledgerOpenCount = ledgerOpen,
            lastScanMode = lastScan?.optString("mode", "idle") ?: "idle",
        )
    }

    internal fun parsePcStatusSnapshot(json: JSONObject): PcSystemGuardianSnapshot {
        val domains = json.optJSONObject("domains")
        val hw = domains?.optJSONObject("hardware_kernel")
        val svc = domains?.optJSONObject("services_scheduler")
        val net = domains?.optJSONObject("network_security")
        val sw = domains?.optJSONObject("software_browser_gaming")
        val gpu = hw?.optJSONObject("gpu")
        val bloom = sw?.optJSONObject("bloom_filter")
        val esc = json.optJSONArray("escalations")

        val tempVal = if (gpu != null && gpu.has("temp_edge_c") && !gpu.isNull("temp_edge_c")) {
            gpu.optInt("temp_edge_c")
        } else {
            null
        }
        val busyVal = if (gpu != null && gpu.has("busy_pct") && !gpu.isNull("busy_pct")) {
            gpu.optInt("busy_pct")
        } else {
            null
        }

        return PcSystemGuardianSnapshot(
            service = json.optString("service", "system-guardian-pc-bridge"),
            version = json.optString("version", "3.3"),
            generatedAt = json.optString("generated_at", ""),
            readinessPct = json.optDouble("readiness_pct", 0.0),
            autonomousReady = json.optBoolean("autonomous_ready", false),
            cpuModel = hw?.optString("cpu_model", "AMD Ryzen 9 5950X") ?: "AMD Ryzen 9 5950X",
            schedExtOps = svc?.optString("sched_ext_ops", "unknown") ?: "unknown",
            gpuTempC = tempVal,
            gpuBusyPct = busyVal,
            pamPasswordOnly = net?.optBoolean("pam_password_only", false) == true,
            mitmOk = net?.optBoolean("mitm_ok", false) == true,
            gatewayArpPermanent = net?.optBoolean("gateway_arp_permanent", false) == true,
            dnsLocked = net?.optBoolean("dns_locked", false) == true,
            bloomDomains = bloom?.optInt("count", 0) ?: 0,
            escalationsCount = esc?.length() ?: 0,
            sentinelServiceState = json.optString("sentinel_service", "unknown"),
        )
    }

    private fun generateHexNonce12(): String {
        val bytes = ByteArray(12)
        random.nextBytes(bytes)
        return bytesToHex(bytes)
    }

    internal fun sha256Hex(bytes: ByteArray): String =
        bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun hmacSha256Hex(key: ByteArray, message: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return bytesToHex(mac.doFinal(message))
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }
}
