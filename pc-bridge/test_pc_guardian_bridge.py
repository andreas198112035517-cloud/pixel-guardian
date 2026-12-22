"""Integration tests for TLS 1.3 + SHA-256 Cert Pin + Mutual HMAC PC System Guardian Bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

BRIDGE_DIR = Path(__file__).resolve().parent
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from pc_guardian_bridge import (  # noqa: E402
    is_allowed_peer_ip,
    sign_payload,
    start_loopback_tcp_relay,
    start_tls_bridge,
    verify_signed_message,
)


class TestPcGuardianTlsBridge(unittest.TestCase):
    def test_peer_ip_policy_allows_rfc1918_and_wireguard_cgnat(self) -> None:
        self.assertTrue(is_allowed_peer_ip("127.0.0.1"))
        self.assertTrue(is_allowed_peer_ip("192.168.1.150"))
        self.assertTrue(is_allowed_peer_ip("100.100.10.20"))
        self.assertFalse(is_allowed_peer_ip("8.8.8.8"))

    def test_live_tls13_cert_pinned_hmac_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg_dir = td_path / "cfg"
            inv_path = td_path / "system_inventory.json"
            inv_path.write_text(
                json.dumps(
                    {
                        "generated_at": "2026-12-22T22:00:00+01:00",
                        "readiness_pct": 100.0,
                        "autonomous_ready": True,
                        "escalations": [],
                        "domains": {
                            "hardware_kernel": {"cpu_model": "AMD Ryzen 9 5950X"},
                            "services_scheduler": {"sched_ext_ops": "lavd"},
                            "network_security": {"pam_password_only": True, "mitm_ok": True, "gateway_arp_permanent": True, "dns_locked": True},
                            "software_browser_gaming": {"bloom_filter": {"count": 90000}},
                        },
                    }
                ),
                encoding="utf-8",
            )

            httpd, creds = start_tls_bridge(
                bind_host="127.0.0.1",
                port=0,
                config_dir=cfg_dir,
                inventory_path=inv_path,
            )
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                client_ctx = ssl.create_default_context(cafile=str(creds["cert_path"]))
                client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                client_ctx.check_hostname = False

                # 1. Valid signed request -> 200 OK + valid TLS 1.3 leaf cert pin + RESP HMAC
                headers = sign_payload(creds["secret_key"], "GET", "/v1/pc-status", b"")
                req = urllib.request.Request(f"https://127.0.0.1:{port}/v1/pc-status", headers=headers, method="GET")
                with urllib.request.urlopen(req, context=client_ctx, timeout=4) as resp:
                    self.assertEqual(resp.status, 200)
                    raw = resp.read()
                    ok, reason = verify_signed_message(
                        creds["secret_key"],
                        method="RESP",
                        path="/v1/pc-status",
                        headers=resp.headers,
                        body=raw,
                    )
                    self.assertTrue(ok, reason)
                    data = json.loads(raw.decode("utf-8"))
                    self.assertEqual(data["readiness_pct"], 100.0)
                    self.assertEqual(data["domains"]["services_scheduler"]["sched_ext_ops"], "lavd")

                # 2. Replay same nonce -> 401
                replay_req = urllib.request.Request(f"https://127.0.0.1:{port}/v1/pc-status", headers=headers, method="GET")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(replay_req, context=client_ctx, timeout=4)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.read()
                ctx.exception.close()

                # 3. Verify cert pin matches DER SHA-256 over TLS 1.3
                import socket as _sock
                with _sock.create_connection(("127.0.0.1", port), timeout=4) as raw_sock:
                    with client_ctx.wrap_socket(raw_sock) as tls_sock:
                        self.assertEqual(tls_sock.version(), "TLSv1.3")
                        der = tls_sock.getpeercert(binary_form=True)
                        self.assertEqual(hashlib.sha256(der).hexdigest(), creds["cert_pin_sha256"])

                # 4. Verify loopback TCP relay forwards traffic accurately
                relay_srv, _ = start_loopback_tcp_relay(
                    listen_host="127.0.0.1",
                    listen_port=0,
                    target_host="127.0.0.1",
                    target_port=port,
                )
                relay_port = relay_srv.server_address[1]
                try:
                    headers2 = sign_payload(creds["secret_key"], "GET", "/v1/pc-status", b"")
                    req2 = urllib.request.Request(f"https://127.0.0.1:{relay_port}/v1/pc-status", headers=headers2, method="GET")
                    with urllib.request.urlopen(req2, context=client_ctx, timeout=4) as resp2:
                        self.assertEqual(resp2.status, 200)
                        _ = resp2.read()
                finally:
                    relay_srv.shutdown()
                    relay_srv.server_close()
            finally:
                httpd.shutdown()
                httpd.server_close()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
