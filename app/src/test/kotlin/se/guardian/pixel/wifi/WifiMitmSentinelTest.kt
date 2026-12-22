package se.guardian.pixel.wifi

import android.net.wifi.WifiInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiMitmSentinelTest {

    @Test
    fun httpProxyInjectionTriggersCriticalMitm() {
        val report = WifiMitmSentinel.evaluateWifiPosture(
            wifiConnected = true,
            ssid = "CoffeeShop",
            bssid = "aa:bb:cc:dd:ee:ff",
            securityType = WifiInfo.SECURITY_TYPE_SAE,
            gatewayIp = "192.168.1.1",
            httpProxyHost = "192.168.1.99:8080",
            captivePortal = false,
            validated = true,
            backgroundWifiScanEnabled = false,
            pinnedProfile = null,
        )
        assertEquals(WifiThreatSeverity.CRITICAL, report.severity)
        assertTrue(report.findings.any { it.code == "SG-WIFI-PROXY" })
    }

    @Test
    fun openAndWepNetworksTriggerCriticalFinding() {
        for (sec in listOf(WifiInfo.SECURITY_TYPE_OPEN, WifiInfo.SECURITY_TYPE_WEP)) {
            val report = WifiMitmSentinel.evaluateWifiPosture(
                wifiConnected = true,
                ssid = "FreeWifi",
                bssid = "11:22:33:44:55:66",
                securityType = sec,
                gatewayIp = "10.0.0.1",
                httpProxyHost = null,
                captivePortal = false,
                validated = true,
                backgroundWifiScanEnabled = false,
                pinnedProfile = null,
            )
            assertEquals(WifiThreatSeverity.CRITICAL, report.severity)
            assertTrue(report.findings.any { it.code == "SG-WIFI-OPEN" })
        }
    }

    @Test
    fun evilTwinBssidGatewayShiftAndCipherDowngradeAreCaught() {
        val pinned = PinnedWifiProfile(
            ssid = "HomeFiber",
            approvedBssids = setOf("00:11:22:33:44:55", "00:11:22:33:44:56"),
            gatewayIp = "192.168.1.1",
            minSecurityType = WifiInfo.SECURITY_TYPE_SAE,
        )

        // Approved mesh BSSID on WPA3 + matching gateway -> SAFE
        val clean = WifiMitmSentinel.evaluateWifiPosture(
            wifiConnected = true,
            ssid = "HomeFiber",
            bssid = "00:11:22:33:44:56",
            securityType = WifiInfo.SECURITY_TYPE_SAE,
            gatewayIp = "192.168.1.1",
            httpProxyHost = null,
            captivePortal = false,
            validated = true,
            backgroundWifiScanEnabled = false,
            pinnedProfile = pinned,
        )
        assertEquals(WifiThreatSeverity.SAFE, clean.severity)
        assertTrue(clean.pinnedMatched)

        // Rogue Evil-Twin BSSID + gateway shift + WPA2 downgrade -> CRITICAL
        val evil = WifiMitmSentinel.evaluateWifiPosture(
            wifiConnected = true,
            ssid = "HomeFiber",
            bssid = "de:ad:be:ef:00:01",
            securityType = WifiInfo.SECURITY_TYPE_PSK,
            gatewayIp = "192.168.1.99",
            httpProxyHost = null,
            captivePortal = false,
            validated = true,
            backgroundWifiScanEnabled = false,
            pinnedProfile = pinned,
        )
        assertEquals(WifiThreatSeverity.CRITICAL, evil.severity)
        assertFalse(evil.pinnedMatched)
        val codes = evil.findings.map { it.code }.toSet()
        assertTrue("SG-WIFI-EVILTWIN" in codes)
        assertTrue("SG-WIFI-GATEWAY" in codes)
        assertTrue("SG-WIFI-DOWNGRADE" in codes)
    }
}
