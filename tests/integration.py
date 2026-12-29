#!/usr/bin/env python3
"""Isolated integration test: mock subscription + mock AnyTLS nodes, no network.

Run: python3 tests/integration.py [path-to-ssr-proxy]
Uses temporary dirs and ports 17890/17893/18xxx.
"""

import base64
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/debug/ssr-proxy").resolve()

CMD_WASTE, CMD_SYN, CMD_PSH, CMD_FIN = 0, 1, 2, 3
CMD_SETTINGS, CMD_ALERT = 4, 5
CMD_SYNACK, CMD_HEART_REQ, CMD_HEART_RESP, CMD_SERVER_SETTINGS = 7, 8, 9, 10


def frame(cmd, sid=0, data=b""):
    return bytes([cmd]) + struct.pack(">IH", sid, len(data)) + data


CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBmjCCASGgAwIBAgIUEFKbxxFgGthHxNPH17XDJikTSYwwCgYIKoZIzj0EAwMw
ITEfMB0GA1UEAwwWcmNnZW4gc2VsZiBzaWduZWQgY2VydDAgFw03NTAxMDEwMDAw
MDBaGA80MDk2MDEwMTAwMDAwMFowITEfMB0GA1UEAwwWcmNnZW4gc2VsZiBzaWdu
ZWQgY2VydDB2MBAGByqGSM49AgEGBSuBBAAiA2IABGeyfdD2yCejZiQDZzWINmvg
do+4AnOaGVr8XDfjiEV0EXeZ9k22DhlpBcFfdKrPNMzp+S41noclAUenxgR/KTqx
cG1x5fwIfiopGnbMkPV4HeHLblqqjBa1/L8RU5315KMYMBYwFAYDVR0RBA0wC4IJ
bm9kZS50ZXN0MAoGCCqGSM49BAMDA2cAMGQCMDZPNkUMzVq55lxuzIjbxZyUDh0A
tfk5JIOh55/ZJ8WzFFoM2Va9yibyGXXhK6vvNgIwZb8VonJoAAaE2YTZAXem8Fq7
RHwxy72QQsSzFgwtUADJTWOuMI5+6C9tjq0oMJbz
-----END CERTIFICATE-----"""

KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBJOxeZqxDkz3APTUN6
tDchz3YF1xy4Qqcfe8QcrH42lZ4GxLY0GXci8txbb1iwmEGhZANiAARnsn3Q9sgn
o2YkA2c1iDZr4HaPuAJzmhla/Fw344hFdBF3mfZNtg4ZaQXBX3SqzzTM6fkuNZ6H
JQFHp8YEfyk6sXBtceX8CH4qKRp2zJD1eB3hy25aqowWtfy/EVOd9eQ=
-----END PRIVATE KEY-----"""


def make_cert(tmpdir):
    cert = tmpdir / "cert.pem"
    key = tmpdir / "key.pem"
    cert.write_text(CERT_PEM)
    key.write_text(KEY_PEM)
    return cert, key


class MockNode:
    """Minimal AnyTLS server that answers HTTP probes itself."""

    def __init__(self, port, password, cert, key, name, ok=True):
        self.port = port
        self.password = password
        self.name = name
        self.ok = ok
        self.hits = 0
        self.lock = threading.Lock()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.ctx = ctx
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(raw,), daemon=True).start()

    def recv_exact(self, conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def read_frame(self, conn):
        hdr = self.recv_exact(conn, 7)
        cmd = hdr[0]
        sid, length = struct.unpack(">IH", hdr[1:])
        data = self.recv_exact(conn, length) if length else b""
        return cmd, sid, data

    def handle(self, raw):
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True)
            digest = self.recv_exact(conn, 32)
            pad_len = struct.unpack(">H", self.recv_exact(conn, 2))[0]
            if pad_len:
                self.recv_exact(conn, pad_len)
            import hashlib
            if digest != hashlib.sha256(self.password.encode()).digest():
                conn.close()
                return
            streams = {}
            while True:
                cmd, sid, data = self.read_frame(conn)
                if cmd == CMD_WASTE or cmd == CMD_SETTINGS:
                    continue
                if cmd == CMD_HEART_REQ:
                    conn.sendall(frame(CMD_HEART_RESP, 0))
                    continue
                if cmd == CMD_SYN:
                    streams[sid] = {"dest": None, "requested": False}
                    continue
                if cmd == CMD_FIN:
                    streams.pop(sid, None)
                    continue
                if cmd == CMD_PSH:
                    state = streams.get(sid)
                    if state is None:
                        continue
                    if state["dest"] is None:
                        # first PSH payload is a SOCKS address
                        if len(data) >= 4 and data[0] == 0x03:
                            host_len = data[1]
                            state["dest"] = data[2:2 + host_len].decode()
                            state["port"] = struct.unpack(">H", data[2 + host_len:4 + host_len])[0]
                        elif data[0] == 0x01:
                            state["dest"] = ".".join(str(b) for b in data[1:5])
                            state["port"] = struct.unpack(">H", data[5:7])[0]
                        continue
                    if state["requested"]:
                        continue
                    state["requested"] = True
                    with self.lock:
                        self.hits += 1
                    if not self.ok:
                        conn.sendall(frame(CMD_FIN, sid))
                        continue
                    body = b"ok"
                    response = (
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" + body
                    )
                    conn.sendall(frame(CMD_PSH, sid, response[:64]))
                    if len(response) > 64:
                        conn.sendall(frame(CMD_PSH, sid, response[64:]))
                    conn.sendall(frame(CMD_FIN, sid))
        except Exception:
            pass
        finally:
            try:
                raw.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def start_subscription_server(port, body):
    import http.server
    payload = base64.urlsafe_b64encode(body.encode()).decode().rstrip("=")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = payload.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def anytls_link(name, port, password, sni="node.test"):
    return f"anytls://{password}@{('127.0.0.1')}:{port}?sni={sni}&insecure=1#{name}"


def wait_port(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def http_via_socks(port, host="example.test"):
    """Send a SOCKS5 CONNECT and a HTTP GET, return first status line."""
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    try:
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        name = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", 80))
        assert s.recv(10)[:2] == b"\x05\x00"
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n" not in data and len(data) < 4096:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.split(b"\r\n", 1)[0].decode(errors="replace")
    finally:
        s.close()


def control(port, method, path, body=None):
    import urllib.request
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def main():
    if not BINARY.exists():
        print(f"binary not found: {BINARY}", file=sys.stderr)
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="ssr-proxy-test-"))
    cert, key = make_cert(tmp)
    password = "test-password"
    sub_port = 18081
    proxy_port = 17890
    control_port = 17893
    node_ports = [18091, 18092, 18093, 18094]
    nodes = [
        MockNode(node_ports[0], password, cert, key, "Large 香港01", ok=True),
        MockNode(node_ports[1], password, cert, key, "Large 日本01", ok=True),
        MockNode(node_ports[2], password, cert, key, "Lil 台湾01", ok=True),
    ]
    # node_ports[3] stays closed to simulate a dead favourite
    links = "\n".join(
        [
            anytls_link("Large 香港01", node_ports[0], password),
            anytls_link("Large 日本01", node_ports[1], password),
            anytls_link("Large 已经掉了", node_ports[3], password),
            anytls_link("Lil 台湾01", node_ports[2], password),
        ]
    )
    srv = start_subscription_server(sub_port, links)

    env = os.environ.copy()
    env.update(
        {
            "SUB_URL": f"http://127.0.0.1:{sub_port}/sub",
            "PROXY_PORT": str(proxy_port),
            "CONTROL_PORT": str(control_port),
            "DATA_DIR": str(tmp / "data"),
            "FAVORITE_PATTERNS": "^Large",
            "ROUTE_TTL_SECONDS": "2",
            "PROBE_TIMEOUT_MS": "1500",
            "CONNECT_TIMEOUT_MS": "2000",
            "FAIL_COOLDOWN_SECONDS": "1",
            "REFRESH_MINUTES": "0",
        }
    )
    log_file = tmp / "ssr-proxy.log"
    proc = subprocess.Popen(
        [str(BINARY)], env=env, stdout=log_file.open("w"), stderr=subprocess.STDOUT
    )
    failures = []
    results = []

    def check(name, cond, detail=""):
        results.append((name, cond, detail))
        if not cond:
            failures.append(f"{name}: {detail}")

    try:
        assert wait_port(proxy_port), "proxy did not bind"
        assert wait_port(control_port), "control API did not bind"
        time.sleep(0.3)

        # 1. favourites discovered from regex, dead favourite is skipped.
        status, stats = control(control_port, "GET", "/v1/stats")
        check("stats 200", status == 200, str(status))
        check("favourite count", stats["favorite_count"] == 3, str(stats["favorite_count"]))
        check("node count", stats["node_count"] == 4, str(stats["node_count"]))

        # 2. first SOCKS request races favourites and gets a working one.
        line = http_via_socks(proxy_port, "alpha.test")
        check("socks request succeeds", "200 OK" in line, line)
        status, stats = control(control_port, "GET", "/v1/stats")
        routes = {r["target"]: r for r in stats["routes"]}
        check("route pinned", "alpha.test:80" in routes, str(routes))
        pinned = routes.get("alpha.test:80", {}).get("node")
        check(
            "pinned to a favourite",
            pinned in ("Large 香港01", "Large 日本01"),
            str(pinned),
        )
        hits_after_first = sum(n.hits for n in nodes)

        # 3. second request reuses the pinned node (no new probes).
        line = http_via_socks(proxy_port, "alpha.test")
        check("second request succeeds", "200 OK" in line, line)
        check(
            "pin reused without extra probe",
            sum(n.hits for n in nodes) == hits_after_first + 1,
            f"{sum(n.hits for n in nodes)} vs {hits_after_first + 1}",
        )

        # 4. after TTL expiry, the destination is probed again.
        time.sleep(2.3)
        line = http_via_socks(proxy_port, "alpha.test")
        check("request after TTL succeeds", "200 OK" in line, line)
        check(
            "TTL triggers re-probe",
            sum(n.hits for n in nodes) > hits_after_first + 1,
            str(sum(n.hits for n in nodes)),
        )

        # 5. control API /v1/test probes favourites (and all_nodes=true probes all).
        status, test = control(
            control_port,
            "POST",
            "/v1/test",
            {"targets": ["http://beta.test/"], "timeout_ms": 1500},
        )
        check("test 200", status == 200, str(status))
        entries = test["results"][0]["nodes"]
        check("test covers favourites", len(entries) == 3, str(len(entries)))
        check("test has a working best", test["results"][0]["best"] in ("Large 香港01", "Large 日本01"), str(test["results"][0]))

        # 6. dynamic favourites change: only ^Lil now.
        status, fav = control(control_port, "POST", "/v1/favorites", {"patterns": ["^Lil"]})
        check("favorites 200", status == 200, str(status))
        check("favorites updated", fav["favorites"] == ["Lil 台湾01"], str(fav["favorites"]))
        control(control_port, "POST", "/v1/clear", {})
        line = http_via_socks(proxy_port, "gamma.test")
        check("gamma succeeds via new favourite", "200 OK" in line, line)
        status, stats = control(control_port, "GET", "/v1/stats")
        gamma = next(r for r in stats["routes"] if r["target"] == "gamma.test:80")
        check("gamma pinned to Lil", gamma["node"] == "Lil 台湾01", gamma["node"])

        # 7. pinned node breaks -> request re-picks another favourite.
        control(control_port, "POST", "/v1/favorites", {"patterns": ["^Large"]})
        control(control_port, "POST", "/v1/clear", {})
        line = http_via_socks(proxy_port, "delta.test")
        check("delta initial ok", "200 OK" in line, line)
        status, stats = control(control_port, "GET", "/v1/stats")
        delta_node = next(r["node"] for r in stats["routes"] if r["target"] == "delta.test:80")
        target_node = next(n for n in nodes if n.name == delta_node)
        target_node.ok = False
        time.sleep(1.2)  # let failure cooldown from the prior probe expire
        line = http_via_socks(proxy_port, "delta.test")
        check("failover request ok", "200 OK" in line, line)
        status, stats = control(control_port, "GET", "/v1/stats")
        delta_after = next(r["node"] for r in stats["routes"] if r["target"] == "delta.test:80")
        check("failover switched node", delta_after != delta_node, f"{delta_node} -> {delta_after}")
        target_node.ok = True

        # 8. all favourites fail -> fall back to non-favourite node.
        for n in nodes:
            if n.name.startswith("Large"):
                n.ok = False
        control(control_port, "POST", "/v1/clear", {})
        time.sleep(1.2)
        line = http_via_socks(proxy_port, "epsilon.test")
        check("fallback succeeds", "200 OK" in line, line)
        status, stats = control(control_port, "GET", "/v1/stats")
        eps = next(r for r in stats["routes"] if r["target"] == "epsilon.test:80")
        check("fell back to Lil node", eps["node"] == "Lil 台湾01", eps["node"])

        # 9. invalid favourite regex is rejected.
        status, err = control(control_port, "POST", "/v1/favorites", {"patterns": ["["]})
        check("bad regex rejected", status == 400, str(status))
    except Exception as exc:
        print("EXCEPTION:", exc)
        print((tmp / "ssr-proxy.log").read_text() if (tmp / "ssr-proxy.log").exists() else "")
        raise
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        for n in nodes:
            n.close()
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    for name, ok, detail in results:
        print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  [{detail}]"))
    if failures:
        print("--- ssr-proxy log ---")
        print((tmp / "ssr-proxy.log").read_text() if (tmp / "ssr-proxy.log").exists() else "")
    print(f"{sum(1 for _, ok, _ in results if ok)}/{len(results)} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
