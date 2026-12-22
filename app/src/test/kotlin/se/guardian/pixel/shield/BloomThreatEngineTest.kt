package se.guardian.pixel.shield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BloomThreatEngineTest {

    private fun loadRealBloomBytes(): ByteArray {
        val candidates = listOf(
            File("src/main/assets/bloom_threats.bin"),
            File("app/src/main/assets/bloom_threats.bin"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate bloom_threats.bin from ${File(".").absolutePath}")
        return file.readBytes()
    }

    @Test
    fun bundledBloomFilterHeaderIsValidAndLoaded() {
        val bytes = loadRealBloomBytes()
        val hdr = BloomThreatEngine.parseBloomHeader(bytes)
        assertTrue("Expected valid SGBF header", hdr.valid)
        assertEquals(BloomThreatEngine.BLOOM_TOTAL_BYTES, hdr.sizeBytes)
        assertEquals(1, hdr.version)
        assertEquals(5, hdr.k)
        assertEquals(21, hdr.pow2)
        assertEquals(90_000L, hdr.count)
    }

    @Test
    fun syntheticThreatMarkersHitBloomAndBlock() {
        val bytes = loadRealBloomBytes()
        assertTrue(BloomThreatEngine.bloomContains(bytes, "malware-test.system-guardian.invalid"))
        assertTrue(BloomThreatEngine.bloomContains(bytes, "phishing-test.system-guardian.invalid"))

        val res = BloomThreatEngine.evaluateUrlRisk(
            "https://malware-test.system-guardian.invalid/drop",
            bloomBytes = bytes,
        )
        assertEquals(BloomThreatEngine.Verdict.BLOCK, res.verdict)
        assertEquals("bloom", res.layer)
        assertTrue(res.score >= 95)
    }

    @Test
    fun swedishTrustedDomainsAndLanAddressesAreAllowed() {
        val bytes = loadRealBloomBytes()
        for (safe in listOf("bankid.se", "https://swish.nu/betala", "swedbank.se", "http://192.168.1.203:9448/v1/status")) {
            val res = BloomThreatEngine.evaluateUrlRisk(safe, bloomBytes = bytes)
            assertEquals("Expected ALLOW for $safe", BloomThreatEngine.Verdict.ALLOW, res.verdict)
        }
    }

    @Test
    fun brandTyposquattingHomographsAndDgaAreBlocked() {
        val bytes = loadRealBloomBytes()
        val malicious = listOf(
            "https://b4nkid-login.xyz/auth",
            "https://swedbank-verify.xyz/konto",
            "https://xn--pypal-4ve.com/login",
            "https://bankid.se@evil-host.xyz/login",
            "https://xk9q4m7p2z8w3v1n5r.xyz/payload",
        )
        for (target in malicious) {
            val res = BloomThreatEngine.evaluateUrlRisk(target, bloomBytes = bytes)
            assertEquals("Expected BLOCK for $target (${res.reasons})", BloomThreatEngine.Verdict.BLOCK, res.verdict)
        }
    }

    @Test
    fun customAllowlistOverridesBlock() {
        val bytes = loadRealBloomBytes()
        val res = BloomThreatEngine.evaluateUrlRisk(
            "malware-test.system-guardian.invalid",
            bloomBytes = bytes,
            customAllowlist = setOf("malware-test.system-guardian.invalid"),
        )
        assertEquals(BloomThreatEngine.Verdict.ALLOW, res.verdict)
        assertFalse(
            BloomThreatEngine.bloomContains(
                bytes,
                "malware-test.system-guardian.invalid",
                allowlist = BloomThreatEngine.SAFE_ROOT_DOMAINS + "malware-test.system-guardian.invalid",
            ),
        )
    }

    @Test
    fun smartModeAllowsUnlistedCleanDomainsWhileStrictModeBlocksEverythingUnlisted() {
        val bytes = loadRealBloomBytes()
        val unlistedClean = "https://example.org/docs"

        val smart = BloomThreatEngine.evaluateUrlRisk(
            unlistedClean,
            bloomBytes = bytes,
            filterMode = BloomThreatEngine.DnsFilterMode.SMART_UNLISTED_REACTION,
        )
        assertEquals(BloomThreatEngine.Verdict.ALLOW, smart.verdict)

        val strictBlocked = BloomThreatEngine.evaluateUrlRisk(
            unlistedClean,
            bloomBytes = bytes,
            filterMode = BloomThreatEngine.DnsFilterMode.STRICT_ALLOWLIST_ONLY,
        )
        assertEquals(BloomThreatEngine.Verdict.BLOCK, strictBlocked.verdict)
        assertEquals("strict_allowlist", strictBlocked.layer)
        assertEquals(100, strictBlocked.score)

        val strictWhitelisted = BloomThreatEngine.evaluateUrlRisk(
            unlistedClean,
            bloomBytes = bytes,
            customAllowlist = setOf("example.org"),
            filterMode = BloomThreatEngine.DnsFilterMode.STRICT_ALLOWLIST_ONLY,
        )
        assertEquals(BloomThreatEngine.Verdict.ALLOW, strictWhitelisted.verdict)
    }
}
