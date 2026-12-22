package se.guardian.pixel.ai

import android.content.Context
import se.guardian.pixel.integrity.BaselineAuditReport
import se.guardian.pixel.shield.BloomThreatEngine
import se.guardian.pixel.shield.ShieldTelemetryState
import se.guardian.pixel.wifi.WifiPostureReport
import se.guardian.pixel.wifi.WifiThreatSeverity

data class BotnetDomainVerdict(
    val blocked: Boolean,
    val score: Int,
    val code: String,
    val reason: String,
)

data class TextThreatAnalysis(
    val rawText: String,
    val score: Int,
    val verdict: BloomThreatEngine.Verdict,
    val zeroWidthCount: Int,
    val bidiOverrideCount: Int,
    val unicodeTagCount: Int,
    val scamPhrasesMatched: List<String>,
    val extractedUrls: List<String>,
    val urlAssessments: List<BloomThreatEngine.RiskAssessment>,
    val botnetHits: List<BotnetDomainVerdict>,
    val reasons: List<String>,
)

data class PreBankCheckItem(
    val label: String,
    val passed: Boolean,
    val detail: String,
)

data class PreBankAuditResult(
    val safeToOpenBank: Boolean,
    val score: Int,
    val checks: List<PreBankCheckItem>,
)

/**
 * Offline defense against botnet C2, cryptominers, Chrome/SMS AI financial vishing,
 * hidden Unicode prompt-injection, and remote-desktop bank-fraud apps.
 */
object AiScamAndBotnetShield {

    private val MINER_AND_C2_MARKERS = listOf(
        "xmrig", "minexmr", "nanopool", "2miners", "hashvault", "supportxmr",
        "coinhive", "cryptoloot", "webmine", "stratum.", "pool.", "moneroocean",
    )

    private val TOR2WEB_SUFFIXES = listOf(
        ".onion.pet", ".onion.ly", ".onion.ws", ".onion.dog", ".tor2web.",
    )

    private val DYNAMIC_DNS_BOTNET_SUFFIXES = listOf(
        ".duckdns.org", ".no-ip.org", ".no-ip.biz", ".ddns.net", ".hopto.org", ".zapto.org",
    )

    private val FINANCIAL_SCAM_PHRASES = listOf(
        "säkerhetskonto",
        "spärrat bankid",
        "ditt bankid spärras",
        "signera med bankid",
        "skanna qr",
        "kortavdelningen",
        "tullavgift",
        "outlöst paket",
        "fjärrsupport",
        "installera anydesk",
        "installera teamviewer",
        "seed phrase",
        "recovery phrase",
        "enter your 12 words",
        "verify your wallet",
        "urgent bank transfer",
    )

    val REMOTE_ACCESS_VISHING_PACKAGES = mapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.carriez.flutter_hbb" to "RustDesk",
        "com.splashtop.remote.pad.v2" to "Splashtop",
        "com.sand.airdroid" to "AirDroid",
    )

    private val URL_EXTRACT_REGEX = Regex(
        """(?:https?://|www\.)[^\s<>"')]+|(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,12})(?:/[^\s<>"')]*)?""",
        RegexOption.IGNORE_CASE,
    )

    fun evaluateDomainBotnetRisk(host: String): BotnetDomainVerdict {
        val h = host.lowercase().trim('.')
        if (h.isEmpty()) return BotnetDomainVerdict(false, 0, "CLEAN", "")

        for (marker in MINER_AND_C2_MARKERS) {
            if (marker in h) {
                return BotnetDomainVerdict(
                    blocked = true,
                    score = 92,
                    code = "SG-BOT-MINER",
                    reason = "Kryptominer/botnet-pool ($marker) blockerad för att skydda batteri och enhet.",
                )
            }
        }
        for (tor in TOR2WEB_SUFFIXES) {
            if (tor in h) {
                return BotnetDomainVerdict(
                    blocked = true,
                    score = 95,
                    code = "SG-BOT-TOR2WEB",
                    reason = "Tor2Web/C2-brygga ($h) blockerad.",
                )
            }
        }
        for (ddns in DYNAMIC_DNS_BOTNET_SUFFIXES) {
            if (h.endsWith(ddns)) {
                return BotnetDomainVerdict(
                    blocked = true,
                    score = 78,
                    code = "SG-BOT-DDNS",
                    reason = "Misstänkt dynamisk botnet/C2-domän ($h).",
                )
            }
        }
        return BotnetDomainVerdict(false, 0, "CLEAN", "")
    }

    fun analyzeTextAndLinks(
        rawText: String,
        bloomBytes: ByteArray? = null,
        customAllowlist: Set<String> = emptySet(),
    ): TextThreatAnalysis {
        var zwCount = 0
        var bidiCount = 0
        var tagCount = 0

        var idx = 0
        while (idx < rawText.length) {
            val cp = rawText.codePointAt(idx)
            when (cp) {
                0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF -> zwCount++
                in 0x202A..0x202E, in 0x2066..0x2069 -> bidiCount++
                in 0xE0000..0xE007F -> tagCount++
            }
            idx += Character.charCount(cp)
        }

        val low = rawText.lowercase()
        val matchedPhrases = FINANCIAL_SCAM_PHRASES.filter { it in low }

        val urls = URL_EXTRACT_REGEX.findAll(rawText)
            .map { it.value.trimEnd('.', ',', ';', '!', '?') }
            .distinct()
            .toList()

        val urlAssessments = urls.map {
            BloomThreatEngine.evaluateUrlRisk(it, bloomBytes = bloomBytes, customAllowlist = customAllowlist)
        }
        val botnetHits = urlAssessments
            .map { evaluateDomainBotnetRisk(it.host) }
            .filter { it.blocked }

        var score = 0
        val reasons = mutableListOf<String>()

        if (zwCount >= 2 || bidiCount > 0 || tagCount > 0) {
            score = maxOf(score, 85)
            reasons.add(
                "AI_PROMPT_INJECTION_UNICODE: Dolda tecken upptäckta (ZW=$zwCount, Bidi=$bidiCount, Tags=$tagCount) — vanligt i AI-promptinjektion och spoofing.",
            )
        }
        if (matchedPhrases.isNotEmpty()) {
            val pts = if (matchedPhrases.size >= 2 || urls.isNotEmpty()) 75 else 50
            score = maxOf(score, pts)
            reasons.add("AI_VISHING_PATTERN: Bedrägeriuttryck upptäckta (${matchedPhrases.joinToString(", ")}).")
        }
        for (u in urlAssessments) {
            if (u.verdict != BloomThreatEngine.Verdict.ALLOW) {
                score = maxOf(score, u.score)
                reasons.add("Länk '${u.host.ifBlank { u.input }}': ${u.reasons.firstOrNull() ?: u.verdict}")
            }
        }
        for (b in botnetHits) {
            score = maxOf(score, b.score)
            reasons.add("${b.code}: ${b.reason}")
        }

        val verdict = when {
            score >= 70 -> BloomThreatEngine.Verdict.BLOCK
            score >= 35 -> BloomThreatEngine.Verdict.WARN
            else -> BloomThreatEngine.Verdict.ALLOW
        }

        return TextThreatAnalysis(
            rawText = rawText,
            score = score.coerceAtMost(100),
            verdict = verdict,
            zeroWidthCount = zwCount,
            bidiOverrideCount = bidiCount,
            unicodeTagCount = tagCount,
            scamPhrasesMatched = matchedPhrases,
            extractedUrls = urls,
            urlAssessments = urlAssessments,
            botnetHits = botnetHits,
            reasons = reasons,
        )
    }

    fun runPreBankCheck(
        context: Context,
        wifi: WifiPostureReport,
        shield: ShieldTelemetryState,
        unapprovedBleCount: Int,
        inventory: BaselineAuditReport?,
    ): PreBankAuditResult {
        val pm = context.packageManager
        val installedRemoteTools = REMOTE_ACCESS_VISHING_PACKAGES.mapNotNull { (pkg, label) ->
            val exists = runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess
            if (exists) label else null
        }

        val checks = mutableListOf<PreBankCheckItem>()
        checks.add(
            PreBankCheckItem(
                label = "TLS 1.3 DoH & Chrome-sköld",
                passed = shield.vpnActive,
                detail = if (shield.vpnActive) "Aktiv för Chrome och alla appar" else "Avstängd — aktivera före bankinloggning",
            ),
        )
        checks.add(
            PreBankCheckItem(
                label = "Wi-Fi MITM-läge",
                passed = wifi.severity != WifiThreatSeverity.CRITICAL,
                detail = if (wifi.severity == WifiThreatSeverity.CRITICAL) {
                    wifi.findings.firstOrNull()?.message ?: "Kritiskt Wi-Fi-fel"
                } else if (wifi.wifiConnected) {
                    "${wifi.ssid} (${wifi.securityLabel})"
                } else {
                    "Ej på Wi-Fi (5G/4G direkt)"
                },
            ),
        )
        checks.add(
            PreBankCheckItem(
                label = "Fjärrstyrningsappar (Vishing)",
                passed = installedRemoteTools.isEmpty(),
                detail = if (installedRemoteTools.isEmpty()) {
                    "Inga kända fjärrskrivbordsappar (AnyDesk/TeamViewer) funna"
                } else {
                    "Installerad: ${installedRemoteTools.joinToString(", ")} — öppna aldrig under pågående telefonsamtal!"
                },
            ),
        )
        val a11yCount = inventory?.posture?.activeAccessibilityServices?.size ?: 0
        checks.add(
            PreBankCheckItem(
                label = "Skärmläsande Accessibility-tjänster",
                passed = a11yCount == 0,
                detail = if (a11yCount == 0) "0 aktiva" else "$a11yCount aktiva — kontrollera behörighet",
            ),
        )
        checks.add(
            PreBankCheckItem(
                label = "Ej godkända Bluetooth/BLE-länkar",
                passed = unapprovedBleCount == 0,
                detail = if (unapprovedBleCount == 0) "0 obehöriga anslutningar" else "$unapprovedBleCount ej godkänd ansluten!",
            ),
        )
        val adbOff = inventory?.posture?.adbEnabled != true
        checks.add(
            PreBankCheckItem(
                label = "USB-felsökning (ADB)",
                passed = adbOff,
                detail = if (adbOff) "Avstängd" else "Påslagen — stäng av efter USB-installation",
            ),
        )

        val passedCount = checks.count { it.passed }
        val score = ((passedCount.toDouble() / checks.size) * 100).toInt()
        val safe = checks.take(3).all { it.passed } && adbOff && unapprovedBleCount == 0
        return PreBankAuditResult(safeToOpenBank = safe, score = score, checks = checks)
    }
}
