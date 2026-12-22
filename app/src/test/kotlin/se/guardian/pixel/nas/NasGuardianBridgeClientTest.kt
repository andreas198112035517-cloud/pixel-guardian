package se.guardian.pixel.nas

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NasGuardianBridgeClientTest {

    @Test
    fun parseSharedKeyHandles64HexAndUtf8() {
        val hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val keyBytes = NasGuardianBridgeClient.parseSharedKey(hex64)
        assertEquals(32, keyBytes.size)
        assertEquals(0x01.toByte(), keyBytes[0])
        assertEquals(0xef.toByte(), keyBytes[31])

        val utf8 = NasGuardianBridgeClient.parseSharedKey("fallback-passphrase")
        assertEquals("fallback-passphrase", String(utf8, Charsets.UTF_8))
    }

    @Test
    fun canonicalSigningMatchesUgreenServerRespProtocol() {
        val key = NasGuardianBridgeClient.parseSharedKey(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        val body = """{"service":"ugreen-nas-guardian","version":"3.3.0"}""".toByteArray(Charsets.UTF_8)
        val ts = "1797950000"
        val nonce = "00112233445566778899aabb"
        val headers = NasGuardianBridgeClient.signPayload(
            secretKey = key,
            method = "RESP",
            path = "/v1/status",
            body = body,
            ts = ts,
            nonce = nonce,
        )

        val (ok, reason) = NasGuardianBridgeClient.verifyResponseSignature(
            secretKey = key,
            path = "/v1/status",
            headers = headers,
            body = body,
            nowEpochSec = 1797950005L,
        )
        assertTrue("Expected ok but got $reason", ok)

        val (skewOk, skewReason) = NasGuardianBridgeClient.verifyResponseSignature(
            secretKey = key,
            path = "/v1/status",
            headers = headers,
            body = body,
            nowEpochSec = 1797950060L,
        )
        assertFalse(skewOk)
        assertEquals("response_timestamp_skew", skewReason)

        val (tamperOk, tamperReason) = NasGuardianBridgeClient.verifyResponseSignature(
            secretKey = key,
            path = "/v1/status",
            headers = headers,
            body = """{"service":"tampered"}""".toByteArray(Charsets.UTF_8),
            nowEpochSec = 1797950005L,
        )
        assertFalse(tamperOk)
        assertEquals("invalid_response_hmac", tamperReason)
    }

    @Test
    fun parsesUgreenAndPcSnapshotsAndEnforcesTlsPinOver5g() {
        assertTrue(NasGuardianBridgeClient.isAllowedLanHost("192.168.1.203"))
        assertTrue(NasGuardianBridgeClient.isAllowedLanHost("100.100.10.20")) // WireGuard/Tailscale CGNAT
        assertTrue(NasGuardianBridgeClient.isAllowedLanHost("127.0.0.1"))
        assertFalse(NasGuardianBridgeClient.isAllowedLanHost("8.8.8.8"))

        val validPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        assertFalse(NasGuardianBridgeClient.isAllowedRemoteHost("8.8.8.8", useTls = false, certPinSha256 = ""))
        assertFalse(NasGuardianBridgeClient.isAllowedRemoteHost("8.8.8.8", useTls = true, certPinSha256 = "bad-pin"))
        assertTrue(NasGuardianBridgeClient.isAllowedRemoteHost("8.8.8.8", useTls = true, certPinSha256 = validPin))

        val nasJson = JSONObject(
            """
            {
              "service": "ugreen-nas-guardian",
              "version": "3.3.0",
              "nas_ip": "192.168.1.203",
              "hardware": {"model": "Rockchip RK3588C", "rknpu_available": true},
              "io_guard": {"read_mb_s": 1.25, "paused": false},
              "ledger": {"open": 0},
              "quarantine_count": 2,
              "last_scan": {"mode": "delta"},
              "tv_isolation": {"nftables_applied": true, "samba_readonly": {"readonly_ok": true}}
            }
            """.trimIndent(),
        )
        val nasSnap = NasGuardianBridgeClient.parseStatusSnapshot(nasJson)
        assertEquals("3.3.0", nasSnap.version)
        assertEquals("Rockchip RK3588C", nasSnap.hardwareModel)
        assertTrue(nasSnap.rknpuActive)
        assertEquals(2, nasSnap.quarantineCount)

        val liveNasJson = JSONObject(
            """
            {
              "service": "ugreen-nas-guardian",
              "version": "3.3.0",
              "nas_ip": "192.168.1.203",
              "hardware": {"dt_model": "Rockchip RK3588C (container)", "rknpu_device_present": false},
              "io_guard": {"read_mb_s": 0.0, "paused": false},
              "ledger": {"active_incidents": []},
              "quarantine_count": 0,
              "last_scan": {"mode": "idle"},
              "tv_isolation": {"nftables_applied": true, "samba_readonly": {"ok": true}}
            }
            """.trimIndent(),
        )
        val liveNasSnap = NasGuardianBridgeClient.parseStatusSnapshot(liveNasJson)
        assertEquals("Rockchip RK3588C (container)", liveNasSnap.hardwareModel)
        assertFalse(liveNasSnap.rknpuActive)
        assertTrue(liveNasSnap.sambaReadonlyOk)
        assertEquals(0, liveNasSnap.ledgerOpenCount)

        val pcJson = JSONObject(
            """
            {
              "service": "system-guardian-pc-bridge",
              "version": "3.3",
              "generated_at": "2026-12-22T22:00:00+01:00",
              "readiness_pct": 100.0,
              "autonomous_ready": true,
              "sentinel_service": "active",
              "escalations": [],
              "domains": {
                "hardware_kernel": {"cpu_model": "AMD Ryzen 9 5950X", "gpu": {"temp_edge_c": 38, "busy_pct": 4}},
                "services_scheduler": {"sched_ext_ops": "lavd"},
                "network_security": {"pam_password_only": true, "mitm_ok": true, "gateway_arp_permanent": true, "dns_locked": true},
                "software_browser_gaming": {"bloom_filter": {"count": 90000}}
              }
            }
            """.trimIndent(),
        )
        val pcSnap = NasGuardianBridgeClient.parsePcStatusSnapshot(pcJson)
        assertEquals(100.0, pcSnap.readinessPct, 0.01)
        assertTrue(pcSnap.autonomousReady)
        assertEquals("AMD Ryzen 9 5950X", pcSnap.cpuModel)
        assertEquals("lavd", pcSnap.schedExtOps)
        assertEquals(38, pcSnap.gpuTempC)
        assertEquals(4, pcSnap.gpuBusyPct)
        assertTrue(pcSnap.pamPasswordOnly)
        assertTrue(pcSnap.mitmOk)
        assertEquals(90000, pcSnap.bloomDomains)
        assertEquals("active", pcSnap.sentinelServiceState)
    }
}
