package se.guardian.pixel.shield

import android.content.Context
import java.io.InputStream
import java.net.IDN
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.ln
import kotlin.math.min

/**
 * Kotlin UInt port of System Guardian's SGBF v1 256 KiB O(1) binary Bloom filter and
 * mathematical URL/domain risk heuristics (bit-identical to web_shield.py & shield_engine.js).
 */
object BloomThreatEngine {

    const val BLOOM_MAGIC = "SGBF"
    const val BLOOM_VERSION = 1
    const val BLOOM_K = 5
    const val BLOOM_POW2 = 21
    const val BLOOM_BITS = 1 shl BLOOM_POW2 // 2,097,152 bits
    const val BLOOM_BITSET_BYTES = BLOOM_BITS ushr 3 // 262,144 bytes (256 KiB)
    const val BLOOM_HEADER_BYTES = 16
    const val BLOOM_TOTAL_BYTES = BLOOM_HEADER_BYTES + BLOOM_BITSET_BYTES // 262,160 bytes

    val SAFE_ROOT_DOMAINS: Set<String> = setOf(
        "localhost", "lan", "local",
        "bankid.com", "bankid.se", "swish.nu", "swedbank.se", "swedbank.com",
        "handelsbanken.se", "handelsbanken.com", "nordea.se", "nordea.com",
        "seb.se", "lansforsakringar.se", "skatteverket.se", "1177.se",
        "kivra.se", "kivra.com", "postnord.se", "klarna.com", "klarna.se",
        "steampowered.com", "steamcommunity.com", "steamstatic.com", "valvesoftware.com",
        "gog.com", "epicgames.com", "discord.com", "discordapp.com",
        "google.com", "google.se", "googleapis.com", "gstatic.com", "youtube.com", "youtu.be",
        "antigravity.google", "github.com", "githubusercontent.com", "gitlab.com",
        "cloudflare.com", "cloudflare-dns.com", "quad9.net",
        "microsoft.com", "live.com", "office.com", "windowsupdate.com",
        "archlinux.org", "cachyos.org", "kde.org", "wikipedia.org",
        "paypal.com", "stripe.com", "proton.me", "protondb.com", "amd.com",
        "svt.se", "sr.se", "inet.se", "komplett.se", "prisjakt.nu", "abuse.ch",
    )

    val PROTECTED_BRANDS: Map<String, Set<String>> = mapOf(
        "steamcommunity" to setOf("steamcommunity.com"),
        "steampowered" to setOf("steampowered.com"),
        "bankid" to setOf("bankid.com", "bankid.se"),
        "swedbank" to setOf("swedbank.se", "swedbank.com"),
        "handelsbanken" to setOf("handelsbanken.se", "handelsbanken.com"),
        "nordea" to setOf("nordea.se", "nordea.com"),
        "skatteverket" to setOf("skatteverket.se"),
        "postnord" to setOf("postnord.se"),
        "kivra" to setOf("kivra.se", "kivra.com"),
        "klarna" to setOf("klarna.com", "klarna.se"),
        "paypal" to setOf("paypal.com"),
        "google" to setOf("google.com", "google.se"),
        "microsoft" to setOf("microsoft.com", "live.com", "office.com"),
        "github" to setOf("github.com"),
        "discord" to setOf("discord.com", "discordapp.com"),
    )

    private val RISKY_TLDS: Set<String> = setOf(
        "xyz", "top", "click", "loan", "work", "gq", "tk", "ml", "cf", "ga",
        "icu", "buzz", "rest", "zip", "mov", "monster", "cfd", "sbs",
    )

    private val DANGEROUS_DOWNLOAD_EXTS = listOf(
        ".scr", ".hta", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf", ".ps1", ".msi",
    )

    private val LURE_KEYWORDS = listOf(
        "login", "signin", "verify", "verifiera", "auth", "security",
        "konto", "update", "support", "gift", "claim", "wallet", "password", "bankid",
    )

    private val SECOND_LEVEL_PUBLIC_TLDS = setOf(
        "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "com.br",
    )

    private val SAFE_SCHEMES = setOf(
        "about", "chrome", "chrome-extension", "thorium", "file", "blob", "edge", "devtools",
    )

    private val IPV4_REGEX = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")

    data class BloomHeader(
        val valid: Boolean,
        val version: Int,
        val k: Int,
        val pow2: Int,
        val sizeBytes: Int,
        val count: Long,
        val updatedAtEpochSec: Long,
    )

    enum class Verdict { ALLOW, WARN, BLOCK }

    enum class DnsFilterMode {
        SMART_UNLISTED_REACTION,
        STRICT_ALLOWLIST_ONLY,
    }

    data class RiskAssessment(
        val input: String,
        val host: String,
        val score: Int,
        val verdict: Verdict,
        val layer: String,
        val reasons: List<String>,
    )

    fun loadFromAssets(context: Context, assetName: String = "bloom_threats.bin"): ByteArray? {
        return runCatching {
            context.assets.open(assetName).use { it.readBytesExactOrAll() }
        }.getOrNull()
    }

    private fun InputStream.readBytesExactOrAll(): ByteArray = readBytes()

    fun parseBloomHeader(bytes: ByteArray?): BloomHeader {
        if (bytes == null || bytes.size != BLOOM_TOTAL_BYTES) {
            return BloomHeader(false, 0, 0, 0, bytes?.size ?: 0, 0L, 0L)
        }
        val magic = String(bytes, 0, 4, Charsets.US_ASCII)
        val buf = ByteBuffer.wrap(bytes, 0, BLOOM_HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.position(4)
        val ver = buf.get().toInt() and 0xFF
        val k = buf.get().toInt() and 0xFF
        val pow2 = buf.short.toInt() and 0xFFFF
        val count = buf.int.toLong() and 0xFFFFFFFFL
        val updatedAt = buf.int.toLong() and 0xFFFFFFFFL
        val valid = magic == BLOOM_MAGIC && ver == BLOOM_VERSION && k == BLOOM_K && pow2 == BLOOM_POW2
        return BloomHeader(valid, ver, k, pow2, bytes.size, count, updatedAt)
    }

    /** Compute 5 bit positions in [0, 2^21) using exact unsigned 32-bit FNV-1a + Murmur3 mix. */
    fun bloomPositions(host: String): IntArray {
        val data = host.lowercase().trim('.').toByteArray(Charsets.UTF_8)
        var h1: UInt = 0x811c9dc5u
        var h2: UInt = 0x9e3779b9u xor data.size.toUInt()
        for (rawByte in data) {
            val b = rawByte.toUByte().toUInt()
            h1 = (h1 xor b) * 0x01000193u
            h2 = (h2 + b) * 0x85ebca6bu
            h2 = h2 xor (h2 shr 13)
        }
        h2 *= 0xc2b2ae35u
        h2 = (h2 xor (h2 shr 16)) or 1u

        val mask = (BLOOM_BITS - 1).toUInt()
        return IntArray(BLOOM_K) { i ->
            ((h1 + i.toUInt() * h2) and mask).toInt()
        }
    }

    fun isDomainInSet(host: String, domainSet: Set<String>): Boolean {
        val h = host.lowercase().trim('.')
        if (h.isEmpty()) return false
        for (d in domainSet) {
            val dl = d.lowercase().trim('.')
            if (dl.isNotEmpty() && (h == dl || h.endsWith(".$dl"))) return true
        }
        return false
    }

    fun candidateDomainSuffixes(host: String): List<String> {
        val h = host.lowercase().trim('.')
        if (h.isEmpty()) return emptyList()
        if (isIpLiteral(h)) return listOf(h)
        val parts = h.split('.').filter { it.isNotEmpty() }
        if (parts.size < 2) return listOf(h)
        val suffixes = ArrayList<String>(parts.size - 1)
        for (i in 0 until parts.size - 1) {
            val cand = parts.subList(i, parts.size).joinToString(".")
            if (parts.size - i == 2 && cand in SECOND_LEVEL_PUBLIC_TLDS) continue
            suffixes.add(cand)
        }
        return suffixes.ifEmpty { listOf(h) }
    }

    fun bloomContains(
        bytes: ByteArray?,
        host: String,
        allowlist: Set<String> = SAFE_ROOT_DOMAINS,
    ): Boolean {
        val hdr = parseBloomHeader(bytes)
        if (!hdr.valid || bytes == null) return false
        val norm = host.lowercase().trim('.')
        if (norm.isEmpty() || isDomainInSet(norm, allowlist)) return false
        for (cand in candidateDomainSuffixes(norm)) {
            if (isDomainInSet(cand, allowlist)) continue
            val positions = bloomPositions(cand)
            var matched = true
            for (pos in positions) {
                val byteVal = bytes[BLOOM_HEADER_BYTES + (pos ushr 3)].toInt() and 0xFF
                if ((byteVal and (1 shl (pos and 7))) == 0) {
                    matched = false
                    break
                }
            }
            if (matched) return true
        }
        return false
    }

    fun evaluateUrlRisk(
        rawInput: String,
        bloomBytes: ByteArray? = null,
        customAllowlist: Set<String> = emptySet(),
        filterMode: DnsFilterMode = DnsFilterMode.SMART_UNLISTED_REACTION,
    ): RiskAssessment {
        val raw = rawInput.trim()
        if (raw.isEmpty()) {
            return RiskAssessment(raw, "", 0, Verdict.ALLOW, "clean", emptyList())
        }
        val low = raw.lowercase()
        if (low.startsWith("javascript:") || low.startsWith("data:text/html")) {
            return RiskAssessment(
                raw,
                "",
                95,
                Verdict.BLOCK,
                "heuristic",
                listOf("SCRIPT_URI_INJECTION: Farlig skript-/HTML-URI"),
            )
        }

        val parsed = parseUrlParts(raw)
            ?: return RiskAssessment(raw, "", 0, Verdict.ALLOW, "clean", emptyList())
        if (parsed.scheme in SAFE_SCHEMES) {
            return RiskAssessment(raw, "", 0, Verdict.ALLOW, "clean", emptyList())
        }

        val rawHostLow = parsed.host.lowercase().trim('.')
        val asciiHost = runCatching {
            if (rawHostLow.isNotEmpty() && !isIpLiteral(rawHostLow)) {
                IDN.toASCII(rawHostLow).lowercase()
            } else {
                rawHostLow
            }
        }.getOrDefault(rawHostLow)

        val allSafe = if (customAllowlist.isEmpty()) {
            SAFE_ROOT_DOMAINS
        } else {
            SAFE_ROOT_DOMAINS + customAllowlist.map { it.lowercase().trim('.') }.filter { it.isNotEmpty() }
        }

        if (!parsed.hasUserinfoAt) {
            if (isPrivateOrLocalIp(asciiHost)) {
                return RiskAssessment(raw, asciiHost, 0, Verdict.ALLOW, "allowlist", listOf("Lokal / LAN-adress"))
            }
            if (isDomainInSet(asciiHost, allSafe)) {
                return RiskAssessment(raw, asciiHost, 0, Verdict.ALLOW, "allowlist", emptyList())
            }
            if (filterMode == DnsFilterMode.STRICT_ALLOWLIST_ONLY && asciiHost.isNotEmpty()) {
                return RiskAssessment(
                    raw,
                    asciiHost,
                    100,
                    Verdict.BLOCK,
                    "strict_allowlist",
                    listOf("STRICT_ALLOWLIST_BLOCK: Domänen ingår inte i din betrodda lista ($asciiHost)"),
                )
            }
        }

        var score = 0
        var layer = "clean"
        val reasons = mutableListOf<String>()

        if (parsed.hasUserinfoAt) {
            score += 95
            layer = "heuristic"
            reasons.add("USERINFO_URL_SPOOF: URL använder '@'-maskering för att dölja riktig värd")
        }

        if (isIpLiteral(asciiHost)) {
            score += 35
            layer = "heuristic"
            reasons.add("RAW_IP_HOST: Direkt IP-adress i URL ($asciiHost)")
        }

        val hasNonLatin = hasSuspiciousNonLatinScript(rawHostLow)
        val labels = asciiHost.split('.').filter { it.isNotEmpty() }
        val tld = labels.lastOrNull().orEmpty()
        val bodyLabels = if (labels.size > 1) labels.dropLast(1) else labels
        val foldedLabels = mutableListOf<String>()

        for (lbl in bodyLabels) {
            if (lbl.startsWith("xn--")) {
                val decodedLbl = runCatching { IDN.toUnicode(lbl) }.getOrDefault(lbl)
                if (hasSuspiciousNonLatinScript(decodedLbl) || hasNonLatin) {
                    score = maxOf(score, 95)
                    layer = "heuristic"
                    reasons.add("IDN_HOMOGRAPH_PUNYCODE: Blandat/främmande alfabet i Punycode ($lbl -> $decodedLbl)")
                } else {
                    val foldedDec = foldSkeleton(decodedLbl)
                    val afterPrefix = lbl.substring(4)
                    val lastDash = afterPrefix.lastIndexOf('-')
                    val stem = if (lastDash > 0) afterPrefix.substring(0, lastDash) else afterPrefix
                    val candidates = setOf(foldedDec, foldSkeleton(stem))
                    for (cand in candidates) {
                        for ((brand, official) in PROTECTED_BRANDS) {
                            if (!isDomainInSet(asciiHost, official) && cand.length >= 5 && levenshtein(cand, brand) <= 1) {
                                score = maxOf(score, 95)
                                layer = "heuristic"
                                reasons.add("IDN_HOMOGRAPH_BRAND: Punycode '$lbl' härmar '$brand'")
                                break
                            }
                        }
                    }
                    foldedLabels.add(foldedDec)
                }
            } else {
                foldedLabels.add(foldSkeleton(lbl))
            }
        }

        if (hasNonLatin && reasons.none { "IDN_HOMOGRAPH" in it }) {
            score = maxOf(score, 95)
            layer = "heuristic"
            reasons.add("IDN_MIXED_SCRIPT: Kyrilliska/grekiska/icke-latinska tecken i domännamn")
        }

        val brandHit = detectBrandSpoof(asciiHost, foldedLabels, tld)
        if (brandHit != null) {
            score = maxOf(score, if (brandHit.first == "BRAND_TYPOSQUATTING") 90 else 85)
            layer = "heuristic"
            reasons.add("${brandHit.first}: ${brandHit.second}")
        }

        if (tld in RISKY_TLDS) {
            score += 25
            if (layer == "clean") layer = "heuristic"
            reasons.add("RISKY_TLD: Högrisk-toppdomän (.$tld)")
        }

        val sld = if (labels.size >= 2) labels[labels.size - 2].replace(Regex("[^a-z0-9]"), "") else ""
        if (sld.length >= 14) {
            val ent = shannonEntropy(sld)
            val vowels = sld.count { it in "aeiouy" }
            val digits = sld.count { it.isDigit() }
            if (ent >= 3.85 && (tld in RISKY_TLDS || (vowels.toDouble() / sld.length) < 0.22 || digits >= 4)) {
                score += 60
                layer = "heuristic"
                reasons.add("DGA_HIGH_ENTROPY: Slumpgenererad domänliknande entropi (H=${"%.2f".format(ent)})")
            }
        }

        val pathQuery = "${parsed.path}?${parsed.query}".lowercase()
        if (LURE_KEYWORDS.any { it in pathQuery } && (score >= 25 || isIpLiteral(asciiHost))) {
            score += 30
            layer = "heuristic"
            reasons.add("CREDENTIAL_LURE_PATH: Inloggnings-/verifieringssökväg på opålitlig värd")
        }

        val cleanPath = parsed.path.lowercase().trimEnd('/')
        for (ext in DANGEROUS_DOWNLOAD_EXTS) {
            if (cleanPath.endsWith(ext)) {
                score += 75
                layer = "heuristic"
                reasons.add("DANGEROUS_DOWNLOAD_EXT: Direktlänk till körbar skript-/binärfil ($ext)")
                break
            }
        }

        if (bloomBytes != null && bloomContains(bloomBytes, asciiHost, allSafe)) {
            score = maxOf(score, 95)
            layer = "bloom"
            reasons.add("THREAT_BLOOM_HIT: Matchning i kompilerat O(1) hotfilter ($asciiHost)")
        }

        val clamped = min(100, score)
        val verdict = when {
            clamped >= 70 -> Verdict.BLOCK
            clamped >= 35 -> Verdict.WARN
            else -> Verdict.ALLOW
        }
        return RiskAssessment(raw, asciiHost, clamped, verdict, layer, reasons)
    }

    private data class UrlParts(
        val scheme: String,
        val host: String,
        val hasUserinfoAt: Boolean,
        val path: String,
        val query: String,
    )

    private fun parseUrlParts(raw: String): UrlParts? {
        val input = if ("://" in raw) raw else "https://$raw"
        val schemeEnd = input.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = input.substring(0, schemeEnd).lowercase()
        val rest = input.substring(schemeEnd + 3)
        val pathIdx = rest.indexOfAny(charArrayOf('/', '?', '#'))
        val authority = if (pathIdx >= 0) rest.substring(0, pathIdx) else rest
        val tail = if (pathIdx >= 0) rest.substring(pathIdx) else ""

        val fragIdx = tail.indexOf('#')
        val withoutFrag = if (fragIdx >= 0) tail.substring(0, fragIdx) else tail
        val qIdx = withoutFrag.indexOf('?')
        val path = if (qIdx >= 0) withoutFrag.substring(0, qIdx) else withoutFrag
        val query = if (qIdx >= 0) withoutFrag.substring(qIdx + 1) else ""

        val atIdx = authority.lastIndexOf('@')
        val hasAt = atIdx >= 0
        val hostPort = if (hasAt) authority.substring(atIdx + 1) else authority
        val host = if (hostPort.startsWith("[")) {
            val closeIdx = hostPort.indexOf(']')
            if (closeIdx > 0) hostPort.substring(0, closeIdx + 1) else hostPort
        } else {
            hostPort.substringBefore(':')
        }
        return UrlParts(scheme, host, hasAt, path.ifEmpty { "/" }, query)
    }

    private fun isIpLiteral(host: String): Boolean {
        val h = host.trim('[', ']')
        if (IPV4_REGEX.matches(h)) {
            return h.split('.').all { (it.toIntOrNull() ?: 999) <= 255 }
        }
        return ':' in h
    }

    private fun isPrivateOrLocalIp(host: String): Boolean {
        val h = host.trim('[', ']')
        if (h == "localhost" || h == "::1" || h == "0.0.0.0") return true
        val parts = h.split('.')
        if (parts.size != 4) return false
        val nums = parts.map { it.toIntOrNull() ?: return false }
        if (nums.any { it < 0 || it > 255 }) return false
        return nums[0] == 127 ||
            nums[0] == 10 ||
            (nums[0] == 192 && nums[1] == 168) ||
            (nums[0] == 172 && nums[1] in 16..31) ||
            (nums[0] == 169 && nums[1] == 254)
    }

    private fun hasSuspiciousNonLatinScript(text: String): Boolean {
        for (ch in text) {
            if (!ch.isLetter()) continue
            val block = Character.UnicodeBlock.of(ch)
            if (block == Character.UnicodeBlock.CYRILLIC ||
                block == Character.UnicodeBlock.CYRILLIC_SUPPLEMENTARY ||
                block == Character.UnicodeBlock.GREEK ||
                block == Character.UnicodeBlock.GREEK_EXTENDED ||
                ch.code > 0x024F
            ) {
                return true
            }
        }
        return false
    }

    private fun foldSkeleton(label: String): String {
        val normalized = java.text.Normalizer.normalize(label.lowercase(), java.text.Normalizer.Form.NFKD)
            .replace(Regex("[\\u0300-\\u036f]"), "")
        val sb = StringBuilder(normalized.length)
        for (ch in normalized) {
            sb.append(
                when (ch) {
                    '0' -> 'o'
                    '1' -> 'l'
                    '3' -> 'e'
                    '4' -> 'a'
                    '5' -> 's'
                    '7' -> 't'
                    '$' -> 's'
                    'ø' -> 'o'
                    'ł' -> 'l'
                    'đ' -> 'd'
                    else -> ch
                },
            )
        }
        return sb.toString()
            .replace("rn", "m")
            .replace("vv", "w")
            .replace(Regex("[^a-z0-9-]"), "")
    }

    private fun levenshtein(a: String, b: String): Int {
        if (a == b) return 0
        if (kotlin.math.abs(a.length - b.length) > 2) return 3
        var prev = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            val cur = IntArray(b.length + 1)
            cur[0] = i
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                cur[j] = minOf(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
            }
            prev = cur
        }
        return prev[b.length]
    }

    private fun shannonEntropy(text: String): Double {
        if (text.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (ch in text) counts[ch] = (counts[ch] ?: 0) + 1
        val n = text.length.toDouble()
        var sum = 0.0
        for (c in counts.values) {
            val p = c / n
            sum -= p * (ln(p) / ln(2.0))
        }
        return sum
    }

    private fun detectBrandSpoof(
        asciiHost: String,
        foldedLabels: List<String>,
        tld: String,
    ): Pair<String, String>? {
        for (lbl in foldedLabels) {
            val parts = lbl.split('-').filter { it.isNotEmpty() }
            for ((brand, official) in PROTECTED_BRANDS) {
                if (isDomainInSet(asciiHost, official)) continue
                if (lbl == brand || (parts.size > 1 && brand in parts)) {
                    return "BRAND_IMPERSONATION" to "Imiterar '$brand' på främmande domän ($asciiHost)"
                }
                if (brand.length >= 6 && lbl.length >= 5) {
                    val dist = levenshtein(lbl, brand)
                    if (dist <= 1 && (tld in RISKY_TLDS || dist == 0 || lbl.length >= 6)) {
                        return "BRAND_TYPOSQUATTING" to "Förväxlingsdomän liknar '$brand' ($lbl.$tld)"
                    }
                }
                for (part in parts) {
                    if (brand.length >= 6 && part.length >= 5 && levenshtein(part, brand) == 1) {
                        return "BRAND_TYPOSQUATTING" to "Förväxlingsetikett '$part' liknar '$brand'"
                    }
                }
            }
        }
        return null
    }
}
