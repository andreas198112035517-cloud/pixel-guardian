package se.guardian.pixel.catalog

/**
 * 100% Free, Zero-Ads, Zero-Telemetry public-good protection model.
 * Every verified security, anti-MITM, BLE, Satellite opt-out, AI/botnet, and privacy
 * hygiene module is enabled free for all users.
 */
object FeatureCatalog {

    enum class ModuleStatus {
        VERIFIED,
        OPTIONAL_HARDWARE,
    }

    data class GuardianModule(
        val id: String,
        val title: String,
        val version: String,
        val summary: String,
        val status: ModuleStatus,
        val unlockedForAllOwners: Boolean = true,
        val subscriptionRequired: Boolean = false,
        val requiresRoot: Boolean = false,
        val requiresDeveloperOptions: Boolean = false,
    )

    data class OwnershipPolicy(
        val isFreeForever: Boolean = true,
        val adsPresent: Boolean = false,
        val subscriptionsEnabled: Boolean = false,
        val telemetryOrAdsPresent: Boolean = false,
        val developerOptionsRequiredInUse: Boolean = false,
        val headline: String = "100 % Gratis & Utan Reklam — Öppen Samhällssköld",
        val promise: String = "Inga prenumerationer, ingen reklam, ingen spårning och inga utvecklarinställningar krävs i drift. Alla verifierade skyddsmoduler ingår direkt.",
    )

    val policy = OwnershipPolicy()

    val modules: List<GuardianModule> = listOf(
        GuardianModule(
            id = "sg-doh-bloom",
            title = "TLS 1.3 DoH + 256 KiB SGBF + Anti-Botnet (Chrome & Alla Appar)",
            version = "v2.0",
            summary = "Krypterar alla DNS-uppslag via TLS 1.3 mot Cloudflare Security (1.1.1.2) utan extern VPN-server och blockerar kryptominers, C2-botnet samt 90 000 hotdomäner.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-wifi-mitm",
            title = "Wi-Fi Anti-MITM, Evil-Twin BSSID-lås & Kill-Switch",
            version = "v2.0",
            summary = "Upptäcker HTTP-proxyinjektion, okrypterade/WEP-nät, krypteringsnedgradering, routerbyte och okänd BSSID — med automatisk Fail-Closed Sinkhole Kill-Switch.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-ble-allowlist",
            title = "Strikt BLE-Vitlista, Kodspärr & Noll-Unicast",
            version = "v2.0",
            summary = "Endast uttryckligen tillagda Bluetooth-enheter godkänns; avvisar oombedda parkopplingskoder och obehöriga BLE-länkar samt skickar noll unicast/reklam.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-satellite-radio",
            title = "Satellitmottagning (NTN) Bortval & 2G/NFC-vakt",
            version = "v2.0",
            summary = "Blockerar oönskad IP-trafik över TRANSPORT_SATELLITE (Android 15+) och ger 1-klicks genvägar för att stänga av satellit, 2G, NFC och Utvecklarläge.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-ai-bank-shield",
            title = "AI-Bedrägeri-, Prompt-Injection- & Bankvakt",
            version = "v2.0",
            summary = "Analyserar delade länkar från Chrome/SMS/chatt för BankID-bluffar, osynliga Unicode-injektioner och fjärrstyrningsappar (AnyDesk/TeamViewer) innan bankinloggning.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-cache-hygiene",
            title = "1-Klicks Cache-, Dold Systemcache- & Urklippsrensning",
            version = "v2.0",
            summary = "Rensar app-/kodcache, skrubbar känsligt urklipp och öppnar Androids inbyggda systemrensning för dold appcache med ett knapptryck.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-titan-honeypot",
            title = "Titan M3 StrongBox Baslinje & Canary Honeypot",
            version = "v2.0",
            summary = "Inventerar paket/certifikat/sidladdningar i user space med Titan M3-signatur och vaktar lockfiler via FileObserver (inotify).",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-pixel-lab",
            title = "Pixel Lab: Super Actua HDR, LTPO & Bit-Perfect USB-DAC",
            version = "v2.0",
            summary = "Mäter 1–120 Hz LTPO live, verifierar sRGB Exact Container (0 % gamut-stretch) och USB-C MIXER_BEHAVIOR_BIT_PERFECT.",
            status = ModuleStatus.VERIFIED,
        ),
        GuardianModule(
            id = "sg-remote-bridge",
            title = "100 % Säker 5G/WireGuard PC System Guardian & NAS-brygga",
            version = "v2.0",
            summary = "TLS 1.3 + SHA-256 Certifikat-Pin + ömsesidig HMAC-SHA256 mot System Guardian på datorn (:9449) och UGREEN NAS (:9448).",
            status = ModuleStatus.OPTIONAL_HARDWARE,
        ),
    )
}
