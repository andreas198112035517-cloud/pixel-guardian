package se.guardian.pixel.shield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import se.guardian.pixel.MainActivity
import se.guardian.pixel.ai.AiScamAndBotnetShield
import se.guardian.pixel.honeypot.ForensicEvent
import se.guardian.pixel.honeypot.ForensicRingBuffer
import se.guardian.pixel.prefs.ProtectionPrefsStore
import se.guardian.pixel.radio.RadioBasebandSentinel
import se.guardian.pixel.wifi.WifiMitmSentinel
import se.guardian.pixel.wifi.WifiThreatSeverity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class DnsShieldEvent(
    val timestampMs: Long,
    val domain: String,
    val verdict: BloomThreatEngine.Verdict,
    val score: Int,
    val layer: String,
    val reason: String,
)

data class ShieldTelemetryState(
    val vpnActive: Boolean = false,
    val dohTls13Active: Boolean = true,
    val killSwitchLockdownActive: Boolean = false,
    val lockdownReason: String? = null,
    val bloomHeader: BloomThreatEngine.BloomHeader? = null,
    val queriesInspected: Long = 0L,
    val threatsBlocked: Long = 0L,
    val lastBlockedDomain: String? = null,
    val customAllowlist: Set<String> = emptySet(),
    val recentEvents: List<DnsShieldEvent> = emptyList(),
)

object ShieldAllowlistStore {
    private const val PREFS = "pixel_guardian_shield_prefs"
    private const val KEY_ALLOWLIST = "custom_allowlist"

    fun load(context: Context): Set<String> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return (prefs.getStringSet(KEY_ALLOWLIST, emptySet()) ?: emptySet())
            .map { it.lowercase().trim('.') }
            .filter { it.isNotEmpty() }
            .toSet()
    }

    fun addDomain(context: Context, domain: String): Set<String> {
        val clean = domain.lowercase().trim().removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore(':').trim('.')
        if (clean.isEmpty()) return load(context)
        val updated = load(context) + clean
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putStringSet(KEY_ALLOWLIST, updated)
            .apply()
        ShieldTelemetry.setCustomAllowlist(updated)
        return updated
    }

    fun removeDomain(context: Context, domain: String): Set<String> {
        val updated = load(context) - domain.lowercase().trim('.')
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putStringSet(KEY_ALLOWLIST, updated)
            .apply()
        ShieldTelemetry.setCustomAllowlist(updated)
        return updated
    }
}

object ShieldTelemetry {
    private val _state = MutableStateFlow(ShieldTelemetryState())
    val state: StateFlow<ShieldTelemetryState> = _state.asStateFlow()

    fun setBloomHeader(header: BloomThreatEngine.BloomHeader?) {
        _state.update { it.copy(bloomHeader = header) }
    }

    fun setCustomAllowlist(allowlist: Set<String>) {
        _state.update { it.copy(customAllowlist = allowlist) }
    }

    fun setVpnState(active: Boolean, dohActive: Boolean, lockdownReason: String?) {
        _state.update {
            it.copy(
                vpnActive = active,
                dohTls13Active = dohActive,
                killSwitchLockdownActive = lockdownReason != null,
                lockdownReason = lockdownReason,
            )
        }
    }

    fun recordQuery(event: DnsShieldEvent) {
        _state.update { cur ->
            val blocked = event.verdict == BloomThreatEngine.Verdict.BLOCK
            val nextEvents = (listOf(event) + cur.recentEvents).take(40)
            cur.copy(
                queriesInspected = cur.queriesInspected + 1L,
                threatsBlocked = cur.threatsBlocked + if (blocked) 1L else 0L,
                lastBlockedDomain = if (blocked) event.domain else cur.lastBlockedDomain,
                recentEvents = nextEvents,
            )
        }
    }
}

/**
 * Local zero-tunnel DNS-over-HTTPS (TLS 1.3 RFC 8484 to Cloudflare Security 1.1.1.2/1.0.0.2)
 * + O(1) SGBF Bloom + AI/Botnet domain filter + Fail-Closed Sinkhole Kill-Switch on
 * CRITICAL Wi-Fi MITM or unwanted Satellite (NTN) attachment.
 */
class GuardianVpnService : VpnService() {

    companion object {
        const val ACTION_START = "se.guardian.pixel.action.START_SHIELD"
        const val ACTION_STOP = "se.guardian.pixel.action.STOP_SHIELD"
        const val ACTION_REFRESH_POLICY = "se.guardian.pixel.action.REFRESH_POLICY"
        private const val CHANNEL_ID = "pixel_guardian_dns_shield"
        private const val NOTIFICATION_ID = 3301
        private const val DNS_PRIMARY = "1.1.1.2"
        private const val DNS_SECONDARY = "1.0.0.2"
        private const val DOH_PRIMARY = "https://1.1.1.2/dns-query"
        private const val DOH_SECONDARY = "https://1.0.0.2/dns-query"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val forwardExecutor = Executors.newFixedThreadPool(4)
    private val running = AtomicBoolean(false)
    private val tunLifecycleLock = Any()
    private val tunWriteLock = Any()

    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var bloomBytes: ByteArray? = null
    private var currentLockdownReason: String? = null
    private var networkCallbackRegistered = false

    private val tls13SocketFactory: SSLSocketFactory by lazy {
        val ctx = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        val base = ctx.socketFactory
        object : SSLSocketFactory() {
            private fun enforceTls13(s: Socket): Socket {
                if (s is SSLSocket) {
                    s.enabledProtocols = arrayOf("TLSv1.3")
                }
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

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (running.get()) {
                evaluateTransportAndReconfigureIfNeeded(networkCapabilities)
            }
        }

        override fun onAvailable(network: Network) {
            if (running.get()) {
                val cm = getSystemService(ConnectivityManager::class.java)
                evaluateTransportAndReconfigureIfNeeded(cm?.getNetworkCapabilities(network))
            }
        }

        override fun onLost(network: Network) {
            if (running.get()) {
                evaluateTransportAndReconfigureIfNeeded(null)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopShield()
                return START_NOT_STICKY
            }
            ACTION_REFRESH_POLICY -> {
                if (running.get()) {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val caps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
                    evaluateTransportAndReconfigureIfNeeded(caps, forceRebuild = false)
                }
                return START_STICKY
            }
            else -> {
                startShield()
                return START_STICKY
            }
        }
    }

    private fun startShield() {
        if (running.getAndSet(true)) return
        ensureNotificationChannel()
        startForeground(
            NOTIFICATION_ID,
            buildNotification(lockdownReason = null),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )

        bloomBytes = BloomThreatEngine.loadFromAssets(this)
        ShieldTelemetry.setBloomHeader(BloomThreatEngine.parseBloomHeader(bloomBytes))
        ShieldTelemetry.setCustomAllowlist(ShieldAllowlistStore.load(this))

        registerTransportMonitor()

        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val initialReason = computeLockdownReason(caps)
        if (!establishTun(lockdownReason = initialReason)) {
            running.set(false)
            unregisterTransportMonitor()
            ShieldTelemetry.setVpnState(active = false, dohActive = false, lockdownReason = null)
            stopSelf()
        }
    }

    private fun computeLockdownReason(caps: NetworkCapabilities?): String? {
        val prefs = ProtectionPrefsStore.load(this)
        if (prefs.satelliteOptOut && RadioBasebandSentinel.hasSatelliteTransport(caps)) {
            return "Satellitlänk (NTN) blockerad enligt ditt bortval."
        }
        if (prefs.wifiAntiMitm && prefs.wifiMitmKillSwitch) {
            val wifi = WifiMitmSentinel.inspectCurrentWifi(this)
            if (wifi.wifiConnected && wifi.severity == WifiThreatSeverity.CRITICAL) {
                return wifi.findings.firstOrNull { it.severity == WifiThreatSeverity.CRITICAL }?.message
                    ?: "Kritisk Wi-Fi MITM upptäckt!"
            }
        }
        return null
    }

    private fun evaluateTransportAndReconfigureIfNeeded(
        caps: NetworkCapabilities?,
        forceRebuild: Boolean = false,
    ) {
        val reason = computeLockdownReason(caps)
        if (reason != currentLockdownReason || forceRebuild) {
            if (reason != null && reason != currentLockdownReason) {
                ForensicRingBuffer(this).append(
                    ForensicEvent(
                        id = UUID.randomUUID().toString().take(8),
                        timestampIso = java.time.Instant.now().toString(),
                        code = "SG-KILLSWITCH",
                        severity = "CRITICAL",
                        message = "Fail-Closed Kill-Switch aktiverad: $reason",
                        targetPath = "GuardianVpnService",
                    ),
                )
            }
            establishTun(lockdownReason = reason)
        }
    }

    private fun establishTun(lockdownReason: String?): Boolean {
        synchronized(tunLifecycleLock) {
            packetLoopJob?.cancel()
            runCatching { tunInterface?.close() }
            tunInterface = null

            val prefs = ProtectionPrefsStore.load(this)
            val builder = Builder()
                .setSession(
                    if (lockdownReason != null) "Pixel Guardian KILL-SWITCH" else "Pixel Guardian DoH TLS 1.3",
                )
                .setMtu(1500)
                .addAddress("10.211.254.1", 30)
                .addDnsServer(DNS_PRIMARY)
                .addDnsServer(DNS_SECONDARY)

            if (lockdownReason != null) {
                // Fail-closed sinkhole: capture all IPv4 + IPv6 traffic and drop it locally
                builder.addAddress("fd00:211:254::1", 126)
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
            } else {
                // DNS-only zero-tunnel mode for full 5G/Wi-Fi speed across Chrome and all apps
                builder.addRoute(DNS_PRIMARY, 32)
                builder.addRoute(DNS_SECONDARY, 32)
                runCatching { builder.addDisallowedApplication(packageName) }
            }

            val pfd = builder.establish() ?: return false
            tunInterface = pfd
            currentLockdownReason = lockdownReason
            ShieldTelemetry.setVpnState(
                active = true,
                dohActive = prefs.dohTls13Strict,
                lockdownReason = lockdownReason,
            )

            val nm = getSystemService(NotificationManager::class.java)
            runCatching { nm?.notify(NOTIFICATION_ID, buildNotification(lockdownReason)) }

            packetLoopJob = scope.launch {
                runPacketLoop(pfd, sinkholeMode = lockdownReason != null)
            }
            return true
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, sinkholeMode: Boolean) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(4096)

        while (running.get()) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Throwable) {
                break
            }
            if (readLen < 0) break
            if (readLen == 0) continue

            val query = DnsPacketCodec.parseIpv4UdpDnsQuery(buffer, readLen)
            if (sinkholeMode) {
                // Drop all non-DNS packets silently; fail DNS immediately with NXDOMAIN
                if (query != null) {
                    writeTunPacket(output, DnsPacketCodec.buildIpv4UdpNxdomainReply(query))
                }
                continue
            }

            if (query == null) continue

            val prefs = ProtectionPrefsStore.load(this)
            val allowlist = ShieldTelemetry.state.value.customAllowlist
            val risk = BloomThreatEngine.evaluateUrlRisk(
                rawInput = query.qName,
                bloomBytes = bloomBytes,
                customAllowlist = allowlist,
            )
            val botHit = if (prefs.antiBotnetAndAiShield && query.qName !in allowlist) {
                AiScamAndBotnetShield.evaluateDomainBotnetRisk(query.qName)
            } else {
                null
            }

            val blockedByBotnet = botHit != null && botHit.blocked
            val finalVerdict = if (blockedByBotnet) BloomThreatEngine.Verdict.BLOCK else risk.verdict
            val finalScore = if (blockedByBotnet) maxOf(risk.score, botHit!!.score) else risk.score
            val finalLayer = if (blockedByBotnet && risk.verdict != BloomThreatEngine.Verdict.BLOCK) {
                "botnet"
            } else {
                risk.layer
            }
            val finalReason = when {
                blockedByBotnet -> botHit!!.reason
                risk.reasons.isNotEmpty() -> risk.reasons.first()
                prefs.dohTls13Strict -> "Cloudflare Security DoH TLS 1.3 ($DNS_PRIMARY)"
                else -> "Cloudflare Security DNS ($DNS_PRIMARY)"
            }

            ShieldTelemetry.recordQuery(
                DnsShieldEvent(
                    timestampMs = System.currentTimeMillis(),
                    domain = query.qName,
                    verdict = finalVerdict,
                    score = finalScore,
                    layer = finalLayer,
                    reason = finalReason,
                ),
            )

            if (finalVerdict == BloomThreatEngine.Verdict.BLOCK) {
                val nxPacket = DnsPacketCodec.buildIpv4UdpNxdomainReply(query)
                writeTunPacket(output, nxPacket)
            } else {
                forwardExecutor.execute {
                    forwardDnsQuery(query, output, prefs.dohTls13Strict, prefs.allowUdp53Fallback)
                }
            }
        }
    }

    private fun forwardDnsQuery(
        query: DnsPacketCodec.ParsedDnsQuery,
        output: FileOutputStream,
        useDohTls13: Boolean,
        allowUdpFallback: Boolean,
    ) {
        if (!running.get()) return
        if (useDohTls13) {
            for (dohUrl in listOf(DOH_PRIMARY, DOH_SECONDARY)) {
                val dohResp = sendDohTls13Query(dohUrl, query.dnsPayload)
                if (dohResp != null && dohResp.size >= 12) {
                    val replyPacket = DnsPacketCodec.buildIpv4UdpDnsForwardReply(
                        query = query,
                        dnsResponsePayload = dohResp,
                        responseLen = dohResp.size,
                    )
                    writeTunPacket(output, replyPacket)
                    return
                }
            }
            if (!allowUdpFallback) {
                // Fail-closed: never downgrade encrypted DoH to plaintext UDP :53 unless user opted in
                writeTunPacket(output, DnsPacketCodec.buildIpv4UdpNxdomainReply(query))
                return
            }
        }

        for (dnsIp in listOf(DNS_PRIMARY, DNS_SECONDARY)) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                if (!protect(socket)) continue
                socket.soTimeout = 2500
                val addr = InetAddress.getByName(dnsIp)
                socket.send(DatagramPacket(query.dnsPayload, query.dnsPayload.size, addr, 53))

                val respBuf = ByteArray(4096)
                val inPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(inPacket)

                val replyPacket = DnsPacketCodec.buildIpv4UdpDnsForwardReply(
                    query = query,
                    dnsResponsePayload = respBuf,
                    responseLen = inPacket.length,
                )
                writeTunPacket(output, replyPacket)
                return
            } catch (_: Throwable) {
                // Fall back to secondary DNS
            } finally {
                runCatching { socket?.close() }
            }
        }
    }

    private fun sendDohTls13Query(endpoint: String, dnsPayload: ByteArray): ByteArray? {
        var conn: HttpsURLConnection? = null
        return try {
            conn = (URL(endpoint).openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = tls13SocketFactory
                requestMethod = "POST"
                connectTimeout = 3000
                readTimeout = 3000
                doOutput = true
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                outputStream.use { it.write(dnsPayload) }
            }
            if (conn.responseCode in 200..299) {
                conn.inputStream.use { it.readBytes() }
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    private fun writeTunPacket(output: FileOutputStream, packet: ByteArray) {
        synchronized(tunWriteLock) {
            runCatching { output.write(packet) }
        }
    }

    private fun registerTransportMonitor() {
        if (networkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder().build()
        runCatching {
            cm.registerNetworkCallback(req, networkCallback)
            networkCallbackRegistered = true
        }
    }

    private fun unregisterTransportMonitor() {
        if (!networkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(networkCallback) }
        networkCallbackRegistered = false
    }

    private fun stopShield() {
        running.set(false)
        unregisterTransportMonitor()
        synchronized(tunLifecycleLock) {
            packetLoopJob?.cancel()
            runCatching { tunInterface?.close() }
            tunInterface = null
            currentLockdownReason = null
        }
        ShieldTelemetry.setVpnState(active = false, dohActive = false, lockdownReason = null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopShield()
        super.onRevoke()
    }

    override fun onDestroy() {
        running.set(false)
        unregisterTransportMonitor()
        synchronized(tunLifecycleLock) {
            packetLoopJob?.cancel()
            runCatching { tunInterface?.close() }
            tunInterface = null
        }
        forwardExecutor.shutdownNow()
        scope.cancel()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val mgr = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Pixel Guardian DNS-sköld",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Lokal TLS 1.3 DoH + 256 KiB Bloom + MITM Kill-Switch utan extern VPN-server."
        }
        mgr.createNotificationChannel(channel)
    }

    private fun buildNotification(lockdownReason: String?): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val title = if (lockdownReason != null) {
            "Nätverk spärrat (Kill-Switch aktiv)"
        } else {
            "Pixel Guardian DoH TLS 1.3 aktiv"
        }
        val text = lockdownReason ?: "Skyddar Chrome & alla appar via 1.1.1.2 TLS 1.3 + SGBF"
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }
}
