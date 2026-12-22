# Pixel Guardian (`se.guardian.pixel`)

**100 % Gratis • 0 % Reklam • 0 % Spårning • 100 % On-Device (Android 14–17 / Stock OS)**

Ett fristående säkerhets- och integritetsskydd för olåsta eller fabriksinlåsta Android-enheter (optimerat för Google Pixel, full `MEETS_STRONG_INTEGRITY` för BankID, Swish & Google Wallet — kräver **varken root, eget OS eller påslagna Utvecklaralternativ i drift**).

> **Ladda ner / Download:**  
> Hämta den signerade Android-appen direkt under [**Releases → `Pixel-Guardian-v2.0.0.apk`**](https://github.com/andreas198112035517-cloud/pixel-guardian/releases/latest) eller lägg till detta repo i **[Obtainium](https://github.com/ImranR98/Obtainium)** (`https://github.com/andreas198112035517-cloud/pixel-guardian`) för automatiska uppdateringar.

---

## Verifierad Release-signatur (APK Signing Certificate SHA-256)
Verifiera alltid att installerad APK matchar denna officiella signatur:
```text
SHA-256: D3:19:8E:FC:73:B3:FF:D9:51:CE:12:CE:75:5B:28:A9:09:AC:5D:1B:14:71:8F:2B:E3:F9:69:10:EE:A6:BF:BF
```

---

## Huvudfunktioner i v2.0.0

1. **TLS 1.3 DoH + 256 KiB SGBF Bloom-filter + Anti-Botnet (Chrome & Alla Appar)**
   - Lokal zero-tunnel `VpnService` som endast fångar DNS-uppslag och krypterar dem via **RFC 8484 TLS 1.3 DNS-over-HTTPS** (`https://1.1.1.2/dns-query` / `1.0.0.2`), vilket stoppar plaintext UDP `:53`-MITM, `90 000` hotdomäner, kryptominers, Tor2Web-gateways och dynamiska C2-domäner. Övrig 5G/Wi-Fi-trafik går direkt utan VPN-flaskhals.
2. **Wi-Fi Anti-MITM, Evil-Twin BSSID-lås & Fail-Closed Kill-Switch**
   - Flaggar HTTP-proxyinjektion (`SG-WIFI-PROXY`), okrypterat/WEP (`SG-WIFI-OPEN`), krypteringsnedgradering (`SG-WIFI-DOWNGRADE`), Captive Portal, router-gatewaybyte och okänd BSSID (`SG-WIFI-EVILTWIN`).
   - Vid **CRITICAL** Wi-Fi-MITM spärrar Kill-Switchen automatiskt all IPv4/IPv6-trafik lokalt tills du kopplar bort nätverket.
3. **Strikt Bluetooth & BLE-Vitlista, Kodspärr & Noll-Unicast**
   - Endast enheter du uttryckligen lägger till i vitlistan godkänns; avvisar oombedda parkopplingskoder (`ACTION_PAIRING_REQUEST`) och obehöriga BLE-länkar, granskar dold BLE-bakgrundsskanning och sänder **0 BLE-annonsering / 0 unicast**.
4. **Satellitmottagning (NTN) Bortval & Basbandsvakt**
   - Upptäcker Android 15+ `TRANSPORT_SATELLITE` och spärrar trafiken om bortval är aktivt, med 1-klicks genvägar till Satellit-inställningar, 2G-avstängning och NFC.
5. **AI-Bedrägeri-, Prompt-Injection- & Bankvakt**
   - Dela länkar eller meddelanden från **Chrome / SMS / chatt → Dela → Pixel Guardian** för offline-analys av BankID-bluffar, osynliga Unicode prompt-injektioner (`Zero-Width`, `Bidi RTL`, `Unicode Tags`) och fjärrstyrningsappar (`AnyDesk`/`TeamViewer`/`RustDesk`) inför bankinloggning.
6. **1-Klicks Cache-, Dold Systemcache- & Urklippsrensning**
   - Rensar app-/kodcache och känsligt urklipp med ett tryck och öppnar Androids systemrensning för dold cache över alla installerade appar.
7. **Titan M3 / StrongBox Baslinje, Canary Honeypot & Pixel Lab**
   - Inventerar alla installerade paket och certifikat mot en hårdvaruförseglad Titan M3 / TEE-baslinje, bevakar lockfiler med `FileObserver` (`inotify`) och mäter Super Actua LTPO (`1–120 Hz`), `sRGB Exact Container` och `USB-C MIXER_BEHAVIOR_BIT_PERFECT`.
8. **Valfri TLS 1.3 + Cert-Pinnad PC & NAS-brygga (`pc-bridge/`)**
   - Koppla telefonen säkert över LAN eller 5G WireGuard/Tailscale till egen Linux-dator/NAS med TLS 1.3 + 256-bitars X.509 SHA-256 certifikat-pin + ömsesidig HMAC-SHA256.

---

## Dokumentation & Integritet
- [Svensk användar- & bygguide (`README_SV.md`)](README_SV.md)
- [Privacy Policy / Integritetspolicy (`PRIVACY_POLICY.md`)](PRIVACY_POLICY.md)
- [Apache License 2.0 (`LICENSE`)](LICENSE)
