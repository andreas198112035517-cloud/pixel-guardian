# Privacy Policy / Integritetspolicy — Pixel Guardian

**Effective Date / Gäller från:** 2026-12-23  
**Developer / Utvecklare:** `andreas198112035517-cloud` (Open Source — Apache 2.0)

---

## English

1. **Zero Data Collection & Zero Telemetry**
   - **Pixel Guardian** processes 100% of data locally on your device. It contains **no** advertisements, **no** analytics SDKs, **no** crash trackers, and sends **zero** personal data, package inventories, location data, Bluetooth lists, or browsing history to the developer or any third party.
2. **Local On-Device `VpnService` (TLS 1.3 DoH Firewall)**
   - The app uses Android's `VpnService` exclusively on-device to inspect DNS queries against a bundled 256 KiB Bloom filter (`bloom_threats.bin`) and forward allowed DNS queries directly over encrypted **RFC 8484 TLS 1.3 DNS-over-HTTPS** to Cloudflare Security DNS (`1.1.1.2` / `1.0.0.2`), or drop traffic locally during an active Wi-Fi MITM or Satellite Kill-Switch lockdown. No traffic is routed to any developer-operated VPN server.
3. **Optional Permissions**
   - `QUERY_ALL_PACKAGES`: Used strictly on-device to compute signing certificate hashes, detect sideloaded APKs, and check for remote-desktop vishing tools before banking. The package list never leaves your phone.
   - `BLUETOOTH_CONNECT` (`neverForLocation`): Used strictly on-device to display your bonded Bluetooth devices and enforce your local allowlist / pairing-code guard. Pixel Guardian emits zero BLE advertisements or unicast broadcasts.
   - `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION`: Strictly optional. Only requested if you choose to enable Wi-Fi Evil-Twin BSSID pinning, because Android requires location permission locally to read the current router's BSSID. Coordinates are never read, stored, or transmitted.
4. **Optional Self-Hosted Bridges**
   - If you explicitly enable the PC or NAS bridge, connections are made strictly to the LAN/WireGuard IP you configure, verified by your own SHA-256 certificate pin and mutual HMAC-SHA256 key stored encrypted inside Android Keystore / StrongBox.

---

## Svenska

1. **Ingen datainsamling & noll spårning**
   - **Pixel Guardian** bearbetar 100 % av all data lokalt på din telefon. Appen innehåller **ingen** reklam, **inga** analys- eller spårnings-SDK:er och skickar **0 byte** persondata, app-listor, platsdata, Bluetooth-listor eller webbhistorik till utvecklaren eller tredje part.
2. **Lokal `VpnService` (TLS 1.3 DoH-brandvägg)**
   - Appen använder Androids `VpnService` enbart lokalt på enheten för att granska DNS-anrop mot det inbyggda 256 KiB Bloom-filtret och skicka godkända DNS-uppslag direkt över krypterad **TLS 1.3 DNS-over-HTTPS** till Cloudflare Security (`1.1.1.2` / `1.0.0.2`), samt spärra trafik lokalt vid Wi-Fi MITM- eller Satellit-Kill-Switch. Ingen trafik går via någon extern VPN-server.
3. **Valfria behörigheter**
   - `QUERY_ALL_PACKAGES`: Används enbart lokalt för att granska appars certifikathashar, sidladdningar och fjärrstyrningsappar inför bankinloggning.
   - `BLUETOOTH_CONNECT`: Används enbart lokalt för din strikta BLE-vitlista och parkopplingskod-spärr. Appen sänder noll BLE-annonsering.
   - `ACCESS_FINE_LOCATION`: Helt valfri — efterfrågas enbart om du aktiverar Evil-Twin BSSID-lås på Wi-Fi (Android kräver behörigheten lokalt för att läsa routerns BSSID). Platskoordinater läses eller skickas aldrig.
