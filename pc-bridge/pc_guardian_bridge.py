#!/usr/bin/env python3
"""Read-only TLS 1.3 + Certificate-Pinned + Mutual HMAC-SHA256 PC System Guardian Bridge (:9449).

Strictly read-only toward ~/.local/share/.system-guardian so Sentinel never sees file edits.
Designed for Pixel Guardian over LAN or 5G WireGuard/Tailscale (100.64.0.0/10) with zero open router ports.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from typing import Any

DEFAULT_CONFIG_DIR = Path.home() / ".config/pixel-guardian-pc-bridge"
DEFAULT_INVENTORY_PATH = Path.home() / ".local/share/.system-guardian/inventory/system_inventory.json"
DEFAULT_PORT = 9449


def canonical_message(method: str, path: str, ts: str, nonce: str, body: bytes) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return f"{method}\n{path}\n{ts}\n{nonce}\n{body_hash}".encode("utf-8")


def sign_payload(
    secret_key: bytes,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    ts: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts_s = ts or str(int(time.time()))
    nonce_s = nonce or secrets.token_hex(12)
    sig = hmac.new(secret_key, canonical_message(method, path, ts_s, nonce_s, body), hashlib.sha256).hexdigest()
    return {
        "X-Guardian-Timestamp": ts_s,
        "X-Guardian-Nonce": nonce_s,
        "X-Guardian-Signature": sig,
    }


def verify_signed_message(
    secret_key: bytes,
    *,
    method: str,
    path: str,
    headers: Any,
    body: bytes,
    seen_nonces: set[str] | None = None,
    nonce_order: deque[tuple[float, str]] | None = None,
    max_skew_s: int = 30,
) -> tuple[bool, str]:
    ts_s = str(headers.get("X-Guardian-Timestamp") or "").strip()
    nonce = str(headers.get("X-Guardian-Nonce") or "").strip()
    sig = str(headers.get("X-Guardian-Signature") or "").strip().lower()
    if not ts_s or not nonce or len(sig) != 64:
        return False, "missing_auth_headers"
    try:
        ts_val = int(ts_s)
    except ValueError:
        return False, "invalid_timestamp"

    now = time.time()
    if abs(now - ts_val) > max_skew_s:
        return False, "timestamp_skew_exceeded"

    if seen_nonces is not None and nonce_order is not None:
        cutoff = now - (max_skew_s * 2)
        while nonce_order and nonce_order[0][0] < cutoff:
            _, old = nonce_order.popleft()
            seen_nonces.discard(old)
        if nonce in seen_nonces:
            return False, "nonce_replay_rejected"

    expected = hmac.new(secret_key, canonical_message(method, path, ts_s, nonce, body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False, "invalid_hmac_signature"

    if seen_nonces is not None and nonce_order is not None:
        seen_nonces.add(nonce)
        nonce_order.append((now, nonce))
    return True, "ok"


def is_allowed_peer_ip(peer_ip: str, *, allow_public_pinned: bool = False) -> bool:
    clean = peer_ip[7:] if peer_ip.startswith("::ffff:") else peer_ip
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if allow_public_pinned:
        return True
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return True
    # WireGuard / Tailscale CGNAT range 100.64.0.0/10
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.IPv4Network("100.64.0.0/10"):
        return True
    return False


def ensure_bridge_credentials(config_dir: Path = DEFAULT_CONFIG_DIR) -> dict[str, Any]:
    """Generate ECDSA P-256 TLS 1.3 cert/key + 256-bit HMAC key with 0600 permissions."""
    config_dir.mkdir(parents=True, exist_ok=True)
    cert_path = config_dir / "bridge_cert.pem"
    key_path = config_dir / "bridge_key.pem"
    hmac_path = config_dir / "bridge_hmac.key"

    if not cert_path.is_file() or not key_path.is_file():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "3650",
                "-nodes",
                "-subj",
                "/CN=pixel-guardian-pc-bridge",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        os.chmod(key_path, 0o600)
        os.chmod(cert_path, 0o644)

    if not hmac_path.is_file():
        hmac_hex = secrets.token_hex(32)
        hmac_path.write_text(hmac_hex + "\n", encoding="utf-8")
        os.chmod(hmac_path, 0o600)
    else:
        hmac_hex = hmac_path.read_text(encoding="utf-8").strip()

    der_out = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    pin_sha256 = hashlib.sha256(der_out).hexdigest()

    return {
        "cert_path": cert_path,
        "key_path": key_path,
        "hmac_path": hmac_path,
        "hmac_hex": hmac_hex,
        "secret_key": bytes.fromhex(hmac_hex) if len(hmac_hex) == 64 else hmac_hex.encode("utf-8"),
        "cert_pin_sha256": pin_sha256,
    }


def read_live_gpu_telemetry(sys_drm_root: Path = Path("/sys/class/drm")) -> dict[str, Any]:
    out: dict[str, Any] = {"busy_pct": None, "temp_edge_c": None}
    if not sys_drm_root.is_dir():
        return out
    for busy_file in sorted(sys_drm_root.glob("card*/device/gpu_busy_percent")):
        try:
            out["busy_pct"] = int(busy_file.read_text(encoding="utf-8").strip())
            break
        except (OSError, ValueError):
            pass
    for temp_file in sorted(sys_drm_root.glob("card*/device/hwmon/hwmon*/temp1_input")):
        try:
            millideg = int(temp_file.read_text(encoding="utf-8").strip())
            out["temp_edge_c"] = round(millideg / 1000)
            break
        except (OSError, ValueError):
            pass
    return out


def collect_pc_guardian_snapshot(
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    sys_drm_root: Path = Path("/sys/class/drm"),
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "service": "system-guardian-pc-bridge",
        "version": "3.3",
        "generated_at": "",
        "readiness_pct": 0.0,
        "autonomous_ready": False,
        "escalations": [],
        "domains": {},
        "sentinel_service": "unknown",
    }
    if inventory_path.is_file():
        try:
            inv = json.loads(inventory_path.read_text(encoding="utf-8"))
            if isinstance(inv, dict):
                payload.update(inv)
        except (OSError, json.JSONDecodeError):
            pass

    live_gpu = read_live_gpu_telemetry(sys_drm_root)
    domains = payload.setdefault("domains", {})
    hw = domains.setdefault("hardware_kernel", {})
    gpu = hw.setdefault("gpu", {})
    if live_gpu["busy_pct"] is not None:
        gpu["busy_pct"] = live_gpu["busy_pct"]
    if live_gpu["temp_edge_c"] is not None:
        gpu["temp_edge_c"] = live_gpu["temp_edge_c"]

    try:
        proc = subprocess.run(
            ["systemctl", "--user", "is-active", "system-guardian-sentinel.service"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        payload["sentinel_service"] = (proc.stdout or proc.stderr or "unknown").strip()
    except OSError:
        payload["sentinel_service"] = "unknown"

    return payload


class PcGuardianBridgeServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        secret_key: bytes,
        inventory_path: Path = DEFAULT_INVENTORY_PATH,
        allow_public_pinned: bool = False,
    ) -> None:
        self.secret_key = secret_key
        self.inventory_path = inventory_path
        self.allow_public_pinned = allow_public_pinned
        self.nonce_lock = threading.Lock()
        self.seen_nonces: set[str] = set()
        self.nonce_order: deque[tuple[float, str]] = deque()
        super().__init__(server_address, _PcBridgeHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class _PcBridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_signed_json(self, code: int, path: str, payload: dict[str, Any]) -> None:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        headers = sign_payload(self.server.secret_key, "RESP", path, raw)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        peer_ip = self.client_address[0]
        if not is_allowed_peer_ip(peer_ip, allow_public_pinned=self.server.allow_public_pinned):
            self._send_signed_json(403, self.path, {"ok": False, "error": f"forbidden_peer:{peer_ip}"})
            return

        with self.server.nonce_lock:
            ok, reason = verify_signed_message(
                self.server.secret_key,
                method="GET",
                path=self.path,
                headers=self.headers,
                body=b"",
                seen_nonces=self.server.seen_nonces,
                nonce_order=self.server.nonce_order,
            )
        if not ok:
            self._send_signed_json(401, self.path, {"ok": False, "error": reason})
            return

        if self.path == "/v1/pc-status":
            snap = collect_pc_guardian_snapshot(self.server.inventory_path)
            self._send_signed_json(200, self.path, snap)
            return

        self._send_signed_json(404, self.path, {"ok": False, "error": "not_found"})


def start_tls_bridge(
    *,
    bind_host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    config_dir: Path = DEFAULT_CONFIG_DIR,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    allow_public_pinned: bool = False,
) -> tuple[PcGuardianBridgeServer, dict[str, Any]]:
    creds = ensure_bridge_credentials(config_dir)
    httpd = PcGuardianBridgeServer(
        (bind_host, port),
        secret_key=creds["secret_key"],
        inventory_path=inventory_path,
        allow_public_pinned=allow_public_pinned,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(creds["cert_path"]), keyfile=str(creds["key_path"]))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd, creds


class _LoopbackRelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], target_host: str, target_port: int) -> None:
        self.target_host = target_host
        self.target_port = target_port
        super().__init__(server_address, _LoopbackRelayHandler)


class _LoopbackRelayHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.create_connection((self.server.target_host, self.server.target_port), timeout=5.0)
            upstream.settimeout(30.0)
            self.request.settimeout(30.0)

            def pipe(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        chunk = src.recv(16384)
                        if not chunk:
                            break
                        dst.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t = threading.Thread(target=pipe, args=(upstream, self.request), daemon=True)
            t.start()
            pipe(self.request, upstream)
            t.join(timeout=2.0)
        except OSError:
            pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass


def start_loopback_tcp_relay(
    *,
    listen_host: str = "127.0.0.1",
    listen_port: int = 19448,
    target_host: str | None = None,
    target_port: int = 9448,
) -> tuple[_LoopbackRelayServer, threading.Thread]:
    """Bind strictly on loopback so Sentinel SG-SEC-005 allows forwarding to UGREEN NAS (:9448)."""
    resolved_target = target_host or os.environ.get("GUARDIAN_NAS_IP", "192.168.1.203")
    srv = _LoopbackRelayServer((listen_host, listen_port), resolved_target, target_port)
    th = threading.Thread(target=srv.serve_forever, name="nas-loopback-relay", daemon=True)
    th.start()
    return srv, th


def _detect_local_ips() -> list[str]:
    ips = ["127.0.0.1"]
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False).stdout
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                idx = parts.index("inet")
                if idx + 1 < len(parts):
                    addr = parts[idx + 1].split("/", 1)[0]
                    if addr not in ips:
                        ips.append(addr)
    except OSError:
        ips.append(socket.gethostbyname(socket.gethostname()))
    return ips


def main() -> None:
    parser = argparse.ArgumentParser(description="Pixel Guardian TLS 1.3 + Cert-Pin PC System Guardian Bridge")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--nas-relay-port", type=int, default=19448, help="Loopback TCP relay port for NAS (0=disabled)")
    parser.add_argument("--nas-target-host", default=os.environ.get("GUARDIAN_NAS_IP", "192.168.1.203"))
    parser.add_argument("--nas-target-port", type=int, default=9448)
    parser.add_argument("--config-dir", type=Path, default=DEFAULT_CONFIG_DIR)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--init", action="store_true", help="Skapa certifikat + HMAC-nyckel och avsluta")
    parser.add_argument("--print-pairing", action="store_true", help="Visa parningsdata för Pixel Guardian")
    parser.add_argument("--allow-public-pinned", action="store_true", help="Tillåt även publik IP med TLS 1.3 + pin + HMAC")
    args = parser.parse_args()

    creds = ensure_bridge_credentials(args.config_dir)
    if args.init or args.print_pairing:
        print("=== Pixel Guardian PC System Guardian Brygga (TLS 1.3 + Cert-Pin + HMAC-SHA256) ===")
        print(f"Adresser (LAN / WireGuard / Tailscale): {', '.join(_detect_local_ips())}")
        print(f"Port: {args.port}")
        print(f"Certifikat SHA-256 Pin: {creds['cert_pin_sha256']}")
        print(f"HMAC-SHA256 Nyckel (64 hex): {creds['hmac_hex']}")
        if args.init:
            return

    relay_srv: _LoopbackRelayServer | None = None
    if args.nas_relay_port > 0:
        relay_srv, _ = start_loopback_tcp_relay(
            listen_host="127.0.0.1",
            listen_port=args.nas_relay_port,
            target_host=args.nas_target_host,
            target_port=args.nas_target_port,
        )
        print(f"NAS Loopback Relay lyssnar på 127.0.0.1:{args.nas_relay_port} -> {args.nas_target_host}:{args.nas_target_port}")

    httpd, _ = start_tls_bridge(
        bind_host=args.bind,
        port=args.port,
        config_dir=args.config_dir,
        inventory_path=args.inventory,
        allow_public_pinned=args.allow_public_pinned,
    )
    print(f"PC System Guardian TLS 1.3 Bridge lyssnar på https://{args.bind}:{args.port}/v1/pc-status")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if relay_srv is not None:
            relay_srv.shutdown()
            relay_srv.server_close()


if __name__ == "__main__":
    main()
