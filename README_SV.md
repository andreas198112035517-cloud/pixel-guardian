# Pixel Guardian v2.0 (`se.guardian.pixel`) — Stock Android & Pixel 11 Pro

**100 % Gratis • 0 % Reklam • 0 % Spårning • 0 % Prenumerationer**

**Pixel Guardian** skyddar stock Android (Android 14–17, inklusive **Pixel 11 Pro**) med låst bootloader och full **`MEETS_STRONG_INTEGRITY`** (BankID, Swish och Google Wallet fungerar orört).

---

## Behöver Utvecklaralternativ / USB-felsökning vara påslaget?
**Nej!** USB-felsökning behövs *bara* om du installerar direkt över USB-kabel från datorn. Så fort appen är installerad (eller när den installeras via Google Play) kan du slå av **Utvecklaralternativ** helt. Appen har en egen påminnelse och genväg under **Integritet → Utvecklaralternativ krävs EJ i drift**.

---

## Skyddsmoduler i v2.0
1. **TLS 1.3 DoH + 256 KiB SGBF + Anti-Botnet (Chrome & Alla Appar)**
   - Lokal zero-tunnel `VpnService` som krypterar DNS med **RFC 8484 TLS 1.3 DNS-over-HTTPS** (`https://1.1.1.2/dns-query` / `1.0.0.2`), blockerar plaintext UDP `:53`-MITM, `90 000` hotdomäner, kryptominers, Tor2Web och dynamiska C2-domäner.
   - Övrig 5G/Wi-Fi-trafik går utanför TUN för full hastighet.
2. **Wi-Fi Anti-MITM, Evil-Twin BSSID-lås & Fail-Closed Kill-Switch**
   - Upptäcker injicerad HTTP-proxy (`SG-WIFI-PROXY`), okrypterat/WEP (`SG-WIFI-OPEN`), krypteringsnedgradering (`SG-WIFI-DOWNGRADE`), Captive Portal, router-gatewaybyte och okänd BSSID (`SG-WIFI-EVILTWIN`).
   - Vid **CRITICAL** Wi-Fi-MITM eller oönskad satellitlänk slår Kill-Switchen automatiskt över TUN i sinkhole-spärr (`0.0.0.0/0` + `::/0`) tills hotet kopplas bort.
3. **Strikt Bluetooth/BLE-Vitlista, Kodspärr & Noll-Unicast**
   - Endast enheter du uttryckligen lägger till i vitlistan godkänns.
   - Oombedda parkopplingskoder (`ACTION_PAIRING_REQUEST`) och ej godkända rena BLE-enheter stoppas/avbryts och larmas direkt.
   - Pixel Guardian gör **0 BLE-annonsering / 0 unicast-utsändning** och kontrollerar dold BLE-bakgrundsskanning.
4. **Satellitmottagning (NTN) Bortval & Basbandsvakt**
   - Upptäcker `NetworkCapabilities.TRANSPORT_SATELLITE` (Android 15+) och spärrar trafiken om **Satellit-bortval** är aktivt, plus 1-klicks genvägar till Satellit-inställningar, 2G-avstängning och NFC/Nearby.
5. **AI-Bedrägeri-, Prompt-Injection- & Bankvakt**
   - Dela länkar eller meddelanden från **Chrome / SMS / chatt → Dela → Pixel Guardian** för offline-analys av BankID-bluffar, osynliga Unicode-injektioner (`Zero-Width`, `Bidi RTL`, `Unicode Tags`) och fjärrstyrningsappar (`AnyDesk`/`TeamViewer`/`RustDesk`) inför bankinloggning.
6. **1-Klicks Cache-, Dold Systemcache- & Urklippsrensning**
   - Rensar app-/kodcache och känsligt urklipp med ett tryck samt öppnar Androids systemrensning för dold cache över alla installerade appar.
7. **100 % Säker 5G/WireGuard PC System Guardian (`127.0.0.1:9449`) & UGREEN NAS (`127.0.0.1:19448 -> 192.168.1.203:9448`)**
   - Körs permanent i bakgrunden via en `systemd --user`-tjänst (`pixel-guardian-pc-bridge.service`, bunden strikt till `127.0.0.1` utan öppna externa portar):
     ```bash
     python3 pc-bridge/pc_guardian_bridge.py --init
     python3 pc-bridge/pc_guardian_bridge.py --print-pairing
     GUARDIAN_NAS_IP=192.168.1.203 python3 pc-bridge/pc_guardian_bridge.py
     ```
   - **Via USB:** Använd `adb reverse tcp:9449 tcp:9449` och `adb reverse tcp:9448 tcp:19448` så når appen både datorn och NAS:en på `127.0.0.1`.
   - **Trådlöst över 5G utan öppna portar på nätverkskortet/routern:** Peka en *utgående* tunnel (t.ex. Tailscale Serve / Cloudflare Zero-Trust Tunnel) mot `127.0.0.1:9449` (och `127.0.0.1:19448`), och behåll `Certifikat SHA-256 Pin` + `HMAC-SHA256 Nyckel` krypterade i telefonens **Titan M3 StrongBox**.

---

## Bygg, Testa & Installera
```bash
python3 -m unittest discover -s pc-bridge -p "test_*.py" -v
export JAVA_HOME="$HOME/.local/share/pixel-guardian-toolchain/jdk-21"
export ANDROID_HOME="$HOME/.local/share/pixel-guardian-toolchain/android-sdk"
./gradlew testDebugUnitTest assembleRelease bundleRelease --no-daemon
```
- **Uppgradera direkt på Pixel via ADB (signerad med egen release-nyckel i `$HOME/.local/share/pixel-guardian-toolchain/signing/` eller `PIXEL_GUARDIAN_KEYSTORE`):**
  ```bash
  "$ANDROID_HOME/platform-tools/adb" install -r app/build/outputs/apk/release/app-release.apk
  ```
- **Release AAB (för Google Play):** `app/build/outputs/bundle/release/app-release.aab`
