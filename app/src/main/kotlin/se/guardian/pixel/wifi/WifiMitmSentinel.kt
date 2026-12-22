package se.guardian.pixel.wifi

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject

data class PinnedWifiProfile(
    val ssid: String,
    val approvedBssids: Set<String>,
    val gatewayIp: String?,
    val minSecurityType: Int,
)

enum class WifiThreatSeverity { SAFE, WARN, CRITICAL }

data class WifiFinding(
    val code: String,
    val severity: WifiThreatSeverity,
    val message: String,
)

data class WifiPostureReport(
    val wifiConnected: Boolean,
    val ssid: String,
    val bssid: String,
    val bssidVisible: Boolean,
    val securityType: Int,
    val securityLabel: String,
    val gatewayIp: String?,
    val httpProxyHost: String?,
    val captivePortal: Boolean,
    val validated: Boolean,
    val backgroundWifiScanEnabled: Boolean,
    val pinnedMatched: Boolean,
    val severity: WifiThreatSeverity,
    val findings: List<WifiFinding>,
)

object PinnedWifiStore {
    private const val PREFS = "pixel_guardian_pinned_wifi"
    private const val KEY_JSON = "profiles_json"

    fun loadAll(context: Context): Map<String, PinnedWifiProfile> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_JSON, null) ?: return emptyMap()
        return runCatching {
            val arr = JSONArray(raw)
            val map = LinkedHashMap<String, PinnedWifiProfile>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val ssid = obj.getString("ssid")
                val bssids = mutableSetOf<String>()
                val barr = obj.optJSONArray("bssids") ?: JSONArray()
                for (j in 0 until barr.length()) {
                    bssids.add(barr.getString(j).lowercase())
                }
                map[ssid] = PinnedWifiProfile(
                    ssid = ssid,
                    approvedBssids = bssids,
                    gatewayIp = obj.optString("gateway").ifBlank { null },
                    minSecurityType = obj.optInt("minSec", WifiInfo.SECURITY_TYPE_PSK),
                )
            }
            map
        }.getOrDefault(emptyMap())
    }

    fun pinNetwork(
        context: Context,
        ssid: String,
        bssid: String,
        gatewayIp: String?,
        securityType: Int,
    ): Map<String, PinnedWifiProfile> {
        val cleanSsid = ssid.trim()
        val cleanBssid = bssid.trim().lowercase()
        if (cleanSsid.isEmpty() || cleanSsid == "<unknown ssid>" || cleanBssid == "02:00:00:00:00:00") {
            return loadAll(context)
        }
        val current = loadAll(context).toMutableMap()
        val existing = current[cleanSsid]
        val mergedBssids = (existing?.approvedBssids ?: emptySet()) + cleanBssid
        val minSec = maxOf(existing?.minSecurityType ?: 0, securityType)
        current[cleanSsid] = PinnedWifiProfile(
            ssid = cleanSsid,
            approvedBssids = mergedBssids,
            gatewayIp = gatewayIp ?: existing?.gatewayIp,
            minSecurityType = minSec,
        )
        saveAll(context, current)
        return current
    }

    fun removeNetwork(context: Context, ssid: String): Map<String, PinnedWifiProfile> {
        val current = loadAll(context).toMutableMap()
        current.remove(ssid)
        saveAll(context, current)
        return current
    }

    private fun saveAll(context: Context, map: Map<String, PinnedWifiProfile>) {
        val arr = JSONArray()
        for (p in map.values) {
            val obj = JSONObject()
            obj.put("ssid", p.ssid)
            obj.put("gateway", p.gatewayIp ?: "")
            obj.put("minSec", p.minSecurityType)
            val barr = JSONArray()
            p.approvedBssids.sorted().forEach { barr.put(it) }
            obj.put("bssids", barr)
            arr.put(obj)
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_JSON, arr.toString())
            .apply()
    }
}

/**
 * Pure + live Wi-Fi Anti-MITM auditor checking HTTP proxy injection, Open/WEP ciphers,
 * cipher downgrade, Captive Portals, Evil-Twin BSSID drift, and gateway spoofing.
 */
object WifiMitmSentinel {

    private const val PLACEHOLDER_MAC = "02:00:00:00:00:00"

    fun securityTypeLabel(secType: Int): String = when (secType) {
        WifiInfo.SECURITY_TYPE_OPEN -> "Öppet (OKRYPTERAT)"
        WifiInfo.SECURITY_TYPE_WEP -> "WEP (OSÄKERT)"
        WifiInfo.SECURITY_TYPE_PSK -> "WPA2-PSK"
        WifiInfo.SECURITY_TYPE_EAP -> "WPA2-Enterprise"
        WifiInfo.SECURITY_TYPE_SAE -> "WPA3-SAE"
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> "WPA3-Enterprise"
        WifiInfo.SECURITY_TYPE_OWE -> "OWE (Enhanced Open)"
        else -> "Okänd ($secType)"
    }

    private fun securityStrengthRank(secType: Int): Int = when (secType) {
        WifiInfo.SECURITY_TYPE_OPEN -> 0
        WifiInfo.SECURITY_TYPE_WEP -> 1
        WifiInfo.SECURITY_TYPE_OWE -> 2
        WifiInfo.SECURITY_TYPE_PSK -> 3
        WifiInfo.SECURITY_TYPE_EAP -> 4
        WifiInfo.SECURITY_TYPE_SAE -> 5
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> 6
        else -> -1
    }

    fun evaluateWifiPosture(
        wifiConnected: Boolean,
        ssid: String,
        bssid: String,
        securityType: Int,
        gatewayIp: String?,
        httpProxyHost: String?,
        captivePortal: Boolean,
        validated: Boolean,
        backgroundWifiScanEnabled: Boolean,
        pinnedProfile: PinnedWifiProfile?,
    ): WifiPostureReport {
        val findings = mutableListOf<WifiFinding>()
        val normBssid = bssid.trim().lowercase()
        val bssidVisible = normBssid.isNotEmpty() && normBssid != PLACEHOLDER_MAC && ssid != "<unknown ssid>"

        if (!wifiConnected) {
            return WifiPostureReport(
                wifiConnected = false,
                ssid = "",
                bssid = "",
                bssidVisible = false,
                securityType = WifiInfo.SECURITY_TYPE_UNKNOWN,
                securityLabel = "Ej ansluten till Wi-Fi",
                gatewayIp = null,
                httpProxyHost = null,
                captivePortal = false,
                validated = false,
                backgroundWifiScanEnabled = backgroundWifiScanEnabled,
                pinnedMatched = false,
                severity = WifiThreatSeverity.SAFE,
                findings = emptyList(),
            )
        }

        if (!httpProxyHost.isNullOrBlank()) {
            findings.add(
                WifiFinding(
                    code = "SG-WIFI-PROXY",
                    severity = WifiThreatSeverity.CRITICAL,
                    message = "HTTP-proxy injicerad på Wi-Fi ($httpProxyHost) — klassisk MITM-vektor!",
                ),
            )
        }

        if (securityType == WifiInfo.SECURITY_TYPE_OPEN || securityType == WifiInfo.SECURITY_TYPE_WEP) {
            findings.add(
                WifiFinding(
                    code = "SG-WIFI-OPEN",
                    severity = WifiThreatSeverity.CRITICAL,
                    message = "Okrypterat eller WEP-nätverk (${securityTypeLabel(securityType)}).",
                ),
            )
        }

        if (captivePortal) {
            findings.add(
                WifiFinding(
                    code = "SG-WIFI-PORTAL",
                    severity = WifiThreatSeverity.WARN,
                    message = "Captive Portal aktiv — trafik kan fångas upp innan inloggning.",
                ),
            )
        }

        var pinnedMatched = false
        if (pinnedProfile != null && bssidVisible) {
            if (normBssid !in pinnedProfile.approvedBssids) {
                findings.add(
                    WifiFinding(
                        code = "SG-WIFI-EVILTWIN",
                        severity = WifiThreatSeverity.CRITICAL,
                        message = "Okänd BSSID $normBssid för låst SSID '${pinnedProfile.ssid}' (möjlig Evil-Twin AP)!",
                    ),
                )
            } else {
                pinnedMatched = true
            }

            val pinnedGw = pinnedProfile.gatewayIp
            if (!pinnedGw.isNullOrBlank() && !gatewayIp.isNullOrBlank() && pinnedGw != gatewayIp) {
                findings.add(
                    WifiFinding(
                        code = "SG-WIFI-GATEWAY",
                        severity = WifiThreatSeverity.CRITICAL,
                        message = "Router-gateway ändrades från $pinnedGw till $gatewayIp!",
                    ),
                )
            }

            val curRank = securityStrengthRank(securityType)
            val minRank = securityStrengthRank(pinnedProfile.minSecurityType)
            if (curRank in 0 until minRank) {
                findings.add(
                    WifiFinding(
                        code = "SG-WIFI-DOWNGRADE",
                        severity = WifiThreatSeverity.CRITICAL,
                        message = "Krypteringsnedgradering upptäckt (${securityTypeLabel(securityType)}).",
                    ),
                )
            }
        }

        if (backgroundWifiScanEnabled) {
            findings.add(
                WifiFinding(
                    code = "SG-WIFI-BGSCAN",
                    severity = WifiThreatSeverity.WARN,
                    message = "Bakgrundsskanning av Wi-Fi är påslagen i Android-inställningar.",
                ),
            )
        }

        val overall = when {
            findings.any { it.severity == WifiThreatSeverity.CRITICAL } -> WifiThreatSeverity.CRITICAL
            findings.any { it.severity == WifiThreatSeverity.WARN } -> WifiThreatSeverity.WARN
            else -> WifiThreatSeverity.SAFE
        }

        return WifiPostureReport(
            wifiConnected = true,
            ssid = ssid,
            bssid = if (bssidVisible) normBssid else PLACEHOLDER_MAC,
            bssidVisible = bssidVisible,
            securityType = securityType,
            securityLabel = securityTypeLabel(securityType),
            gatewayIp = gatewayIp,
            httpProxyHost = httpProxyHost,
            captivePortal = captivePortal,
            validated = validated,
            backgroundWifiScanEnabled = backgroundWifiScanEnabled,
            pinnedMatched = pinnedMatched,
            severity = overall,
            findings = findings,
        )
    }

    fun hasFineLocationPermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    @Suppress("DEPRECATION")
    fun inspectCurrentWifi(context: Context): WifiPostureReport {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val activeNet = cm?.activeNetwork
        val caps = if (activeNet != null) cm.getNetworkCapabilities(activeNet) else null
        val linkProps = if (activeNet != null) cm.getLinkProperties(activeNet) else null
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        val bgScan = runCatching {
            Settings.Global.getInt(context.contentResolver, "wifi_scan_always_enabled", 0) == 1
        }.getOrDefault(false)

        if (!isWifi) {
            return evaluateWifiPosture(
                wifiConnected = false,
                ssid = "",
                bssid = "",
                securityType = WifiInfo.SECURITY_TYPE_UNKNOWN,
                gatewayIp = null,
                httpProxyHost = null,
                captivePortal = false,
                validated = false,
                backgroundWifiScanEnabled = bgScan,
                pinnedProfile = null,
            )
        }

        val transportWifi = caps?.transportInfo as? WifiInfo
        val mgrWifi = runCatching {
            context.applicationContext.getSystemService(WifiManager::class.java)?.connectionInfo
        }.getOrNull()
        val wifiInfo = transportWifi ?: mgrWifi

        val rawSsid = wifiInfo?.ssid?.trim()?.removeSurrounding("\"") ?: "<unknown ssid>"
        val bssid = wifiInfo?.bssid?.trim()?.lowercase() ?: PLACEHOLDER_MAC
        val secType = runCatching { wifiInfo?.currentSecurityType ?: WifiInfo.SECURITY_TYPE_UNKNOWN }
            .getOrDefault(WifiInfo.SECURITY_TYPE_UNKNOWN)

        val gateway = linkProps?.routes?.firstOrNull { it.isDefaultRoute && it.hasGateway() }
            ?.gateway?.hostAddress
        val proxyHost = linkProps?.httpProxy?.let { p ->
            if (!p.host.isNullOrBlank()) "${p.host}:${p.port}" else p.pacFileUrl?.toString()
        }
        val captive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true

        val pinned = PinnedWifiStore.loadAll(context)[rawSsid]
        return evaluateWifiPosture(
            wifiConnected = true,
            ssid = rawSsid,
            bssid = bssid,
            securityType = secType,
            gatewayIp = gateway,
            httpProxyHost = proxyHost,
            captivePortal = captive,
            validated = validated,
            backgroundWifiScanEnabled = bgScan,
            pinnedProfile = pinned,
        )
    }
}
