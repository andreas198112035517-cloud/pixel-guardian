package se.guardian.pixel.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import se.guardian.pixel.shield.BloomThreatEngine

class AiScamAndBotnetShieldTest {

    @Test
    fun detectsBotnetMinersAndTor2WebDomains() {
        val miner = AiScamAndBotnetShield.evaluateDomainBotnetRisk("pool.minexmr.com")
        assertTrue(miner.blocked)
        assertEquals("SG-BOT-MINER", miner.code)

        val tor = AiScamAndBotnetShield.evaluateDomainBotnetRisk("c2gateway.onion.pet")
        assertTrue(tor.blocked)
        assertEquals("SG-BOT-TOR2WEB", tor.code)

        val clean = AiScamAndBotnetShield.evaluateDomainBotnetRisk("bankid.se")
        assertFalse(clean.blocked)
    }

    @Test
    fun detectsUnicodePromptInjectionAndSwedishBankScamText() {
        val injected = "Hej! Kontrollera \u200B\u200B\u202EekniL och signera med bankid på säkerhetskonto https://b4nkid-login.xyz"
        val res = AiScamAndBotnetShield.analyzeTextAndLinks(injected)
        assertEquals(BloomThreatEngine.Verdict.BLOCK, res.verdict)
        assertTrue(res.zeroWidthCount >= 2)
        assertTrue(res.bidiOverrideCount >= 1)
        assertTrue(res.scamPhrasesMatched.isNotEmpty())
        assertTrue(res.reasons.any { "AI_PROMPT_INJECTION_UNICODE" in it })
        assertTrue(res.reasons.any { "AI_VISHING_PATTERN" in it })
    }

    @Test
    fun safeSwedishMessageIsAllowed() {
        val benign = "Hej! Kolla https://bankid.se för officiell information."
        val res = AiScamAndBotnetShield.analyzeTextAndLinks(benign)
        assertEquals(BloomThreatEngine.Verdict.ALLOW, res.verdict)
    }
}
