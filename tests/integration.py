#!/usr/bin/env python3
"""隔离集成测试。只使用临时目录和 17xxx/19xxx 测试端口。"""

import base64
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/debug/ssr-proxy").resolve()
NAMES = ["001 法国 Large A", "002 德国 Large B", "003 荷兰 Large C"]
ALPHA = "alpha.test"
BETA = "beta.test"
GENERIC = "https://www.gstatic.com/generate_204"
ALPHA_URL = "https://alpha.test/"
BETA_URL = "https://beta.test/"

FAKE_MIHOMO = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import re
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

state = Path(os.environ["FAKE_STATE_DIR"])
port = int(os.environ["FAKE_CONTROLLER_PORT"])

def read_json(name, default):
    try:
        return json.loads((state / name).read_text())
    except FileNotFoundError:
        return default

def write_json(name, value):
    (state / name).write_text(json.dumps(value, ensure_ascii=False))

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/version":
            self.send_json(200, {"version": "fake-mihomo"})
            return
        if parsed.path == "/connections":
            connections = [{"metadata": item} for item in read_json("connections.json", [])]
            self.send_json(200, {"connections": connections, "downloadTotal": 0, "uploadTotal": 0})
            return
        match = re.fullmatch(r"/proxies/([^/]+)/delay", parsed.path)
        if match:
            node = unquote(match.group(1))
            url = parse_qs(parsed.query)["url"][0]
            delay = read_json("delays.json", {}).get(node + "|" + url, 100)
            if delay and delay > 0:
                self.send_json(200, {"delay": delay})
            else:
                self.send_json(502, {"message": "probe failed"})
            return
        self.send_json(404, {"message": "not found"})

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        parsed = urlparse(self.path)
        if parsed.path == "/configs":
            reloads = read_json("reloads.json", {"count": 0})
            reloads["count"] += 1
            write_json("reloads.json", reloads)
            self.send_json(204, {})
            return
        match = re.fullmatch(r"/proxies/([^/]+)", parsed.path)
        if match:
            group = unquote(match.group(1))
            config = Path(sys.argv[sys.argv.index("-f") + 1]).read_text()
            groups = set(re.findall(r"^  - name: (D_[0-9A-F]+|PROXY|EXCHANGE|ALL_NODES)$", config, re.M))
            if group not in groups:
                self.send_json(404, {"message": "group not loaded"})
                return
            selections = read_json("selections.json", {})
            selections[group] = body["name"]
            write_json("selections.json", selections)
            self.send_json(204, {})
            return
        self.send_json(404, {"message": "not found"})

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
'''


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def subscription(names=None):
    names = NAMES if names is None else names
    lines = []
    for index, name in enumerate(names):
        short_name = name if name[:1].isalpha() else name[4:]
        raw = f"127.0.0.{index + 10}:10001:origin:aes-256-cfb:plain:{b64('test-password')}/?remarks={b64(short_name)}"
        lines.append("ssr://" + b64(raw))
    return ("\n".join(lines)).encode()


def free_ports():
    for port in [17890, 17892, 17893, 18080, 19090, 11053]:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise RuntimeError(f"test port {port} is occupied")


def api(port, method, path, value=None):
    body = None if value is None else json.dumps(value).encode()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Content-Type": "application/json"} if body is not None else {}
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = json.loads(response.read())
    connection.close()
    if response.status != 200:
        raise AssertionError(f"API {method} {path}: {response.status}: {data}")
    return data


def pins():
    stats = api(17893, "GET", "/v1/stats")
    return {item["domain"]: item["node"] for item in stats["domains"]}


def wait_for(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except (OSError, AssertionError):
            pass
        time.sleep(0.1)
    raise AssertionError(f"condition was not met; last value: {last}")


def main():
    free_ports()
    temp = Path(tempfile.mkdtemp(prefix="ssr-proxy-test-"))
    process = None
    real_mihomo = None
    subscription_server = None
    try:
        (temp / "bin").mkdir()
        (temp / "run").mkdir()
        fake = temp / "bin/fake-mihomo"
        fake.write_text(FAKE_MIHOMO)
        fake.chmod(0o755)
        delays = {}
        for index, node in enumerate(NAMES):
            delays[node + "|" + GENERIC] = 20 + index * 10
            delays[node + "|https://www.google.com/generate_204"] = 20 + index * 10
        delays.update({
            NAMES[0] + "|" + ALPHA_URL: 0,
            NAMES[1] + "|" + ALPHA_URL: 80,
            NAMES[2] + "|" + ALPHA_URL: 100,
            NAMES[0] + "|" + BETA_URL: 50,
            NAMES[1] + "|" + BETA_URL: 0,
            NAMES[2] + "|" + BETA_URL: 40,
        })
        (temp / "delays.json").write_text(json.dumps(delays, ensure_ascii=False))
        (temp / "connections.json").write_text(json.dumps([
            {"host": ALPHA, "destinationIP": "203.0.113.1"},
            {"host": BETA, "destinationIP": "203.0.113.2"},
        ]))

        class SubscriptionHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = subscription()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        subscription_server = http.server.HTTPServer(("127.0.0.1", 18080), SubscriptionHandler)
        threading.Thread(target=subscription_server.serve_forever, daemon=True).start()

        environment = os.environ.copy()
        environment.update({
            "SUB_URL": "http://127.0.0.1:18080/subscription",
            "DATA_DIR": str(temp),
            "MIHOMO_BIN": str(fake),
            "PROXY_PORT": "17890",
            "REDIR_PORT": "17892",
            "CONTROL_PORT": "17893",
            "CONTROLLER_PORT": "19090",
            "DNS_PORT": "11053",
            "REFRESH_MINUTES": "0",
            "CONNECTION_POLL_INTERVAL_SECONDS": "1",
            "NODE_CHECK_INTERVAL_SECONDS": "1",
            "TARGET_CHECK_INTERVAL_SECONDS": "1",
            "PROBE_INTERVAL_SECONDS": "2",
            "DOMAIN_ROTATE_INTERVAL_SECONDS": "1",
            "DOMAIN_STATS_MIN_CONNECTIONS": "1",
            "PROBE_TIMEOUT_MS": "500",
            "FAKE_STATE_DIR": str(temp),
            "FAKE_CONTROLLER_PORT": "19090",
        })
        log = open(temp / "wrapper.log", "w")
        process = subprocess.Popen(
            [str(BINARY)],
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        initial = wait_for(lambda: (lambda p: p if len(p) == 2 and p.get(ALPHA) != p.get(BETA) else None)(pins()))
        assert initial[ALPHA] != initial[BETA], f"domains did not split: {initial}"
        assert initial[ALPHA] == NAMES[1], initial
        assert initial[BETA] == NAMES[0], initial
        print("[ok] different domains use different nodes:", initial)

        time.sleep(2)
        assert pins() == initial, f"sticky assignments changed without failure: {pins()}"
        print("[ok] domains keep the same nodes while probes pass")

        delays[NAMES[1] + "|" + GENERIC] = 0
        delays[NAMES[1] + "|https://www.google.com/generate_204"] = 0
        (temp / "delays.json").write_text(json.dumps(delays, ensure_ascii=False))
        failover_start = time.monotonic()
        changed = wait_for(lambda: (lambda p: p if p.get(ALPHA) != initial[ALPHA] else None)(pins()))
        failover_seconds = time.monotonic() - failover_start
        assert failover_seconds < 8.0, failover_seconds
        assert changed[ALPHA] == NAMES[2], changed
        assert changed[BETA] == initial[BETA], changed
        print(f"[ok] failed active probe switches only the affected domain in {failover_seconds:.2f}s:", changed)

        result = api(17893, "POST", "/v1/test", {
            "targets": [ALPHA],
            "target_set": {"name": "work", "targets": [BETA]},
        })
        assert result["target_set"] == "work"
        assert result["source"] == "request"
        assert result["best"]["node"] == NAMES[2], result["best"]
        assert result["best"]["success"] == 2
        assert result["best"]["success_rate"] == 1.0
        assert result["best"]["average_delay_ms"] == 70
        assert len(result["nodes"]) == 3
        assert all(len(node["results"]) == 2 for node in result["nodes"])
        print("[ok] control API tests every node and returns the best node with details")

        from_stats = api(17893, "POST", "/v1/test", {})
        assert from_stats["source"] == "connection-stats"
        assert from_stats["targets"] == [ALPHA_URL, BETA_URL]
        assert from_stats["best"]["node"] == NAMES[2]
        print("[ok] control API reuses frequent targets from connection statistics")

        stats = api(17893, "GET", "/v1/stats")
        assert len(stats["node_health"]) >= 3
        assert len(stats["target_health"]) >= 6
        assert stats["pool"]["workers"] >= 1
        assert stats["pool"]["redundancy"] >= 2
        assert stats["proxy_node"] == NAMES[0]
        print("[ok] stats report probe pool and proxy selection")
        config = (temp / "run/config.yaml").read_text()
        for item in stats["domains"]:
            assert f"  - name: {item['group']}" in config
            assert f"  - DOMAIN,{item['domain']},{item['group']}" in config
        assert "mixed-port: 17890" in config
        assert "external-controller: 127.0.0.1:19090" in config
        print("[ok] generated config contains sticky groups and isolated test ports")
        mihomo_test = os.environ.get("MIHOMO_TEST_BIN")
        if mihomo_test:
            subprocess.run(
                [mihomo_test, "-t", "-d", str(temp / "run"), "-f", str(temp / "run/config.yaml")],
                check=True,
                timeout=20,
            )
            print("[ok] real mihomo accepted the generated dynamic config")

            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
            process = None
            real_log = open(temp / "real-mihomo.log", "w")
            real_mihomo = subprocess.Popen(
                [mihomo_test, "-d", str(temp / "run"), "-f", str(temp / "run/config.yaml")],
                stdout=real_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            wait_for(lambda: api(19090, "GET", "/version"))
            group = stats["domains"][0]["group"]
            node = stats["domains"][0]["node"]
            encoded_group = urllib.parse.quote(group, safe="")

            def real_put(path, value):
                connection = http.client.HTTPConnection("127.0.0.1", 19090, timeout=10)
                body = json.dumps(value).encode()
                connection.request("PUT", path, body=body, headers={"Content-Type": "application/json"})
                response = connection.getresponse()
                response.read()
                status = response.status
                connection.close()
                assert status == 204, (path, status)

            real_put(f"/proxies/{encoded_group}", {"name": node})
            real_put("/configs?force=true", {"path": str(temp / "run/config.yaml")})
            os.killpg(real_mihomo.pid, signal.SIGTERM)
            real_mihomo.wait(timeout=5)
            real_mihomo = None
            print("[ok] real mihomo supported group selection and hot reload APIs")
        print("PASS: all integration checks")
    except Exception:
        if (temp / "wrapper.log").exists():
            print("\n--- wrapper log ---\n" + (temp / "wrapper.log").read_text())
        raise
    finally:
        if real_mihomo is not None and real_mihomo.poll() is None:
            os.killpg(real_mihomo.pid, signal.SIGTERM)
            real_mihomo.wait(timeout=5)
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        if subscription_server is not None:
            subscription_server.shutdown()
            subscription_server.server_close()
        shutil.rmtree(temp)


def fallback_test():
    free_ports()
    eu_names = ["\u6cd5\u56fd Large A", "\u5fb7\u56fd Large B"]
    asia_names = ["\u65e5\u672c Large C", "\u9999\u6e2f Large D"]
    names = eu_names + asia_names
    parsed_names = [f"{index + 1:03d} {name}" for index, name in enumerate(names)]
    temp = Path(tempfile.mkdtemp(prefix="ssr-proxy-fallback-"))
    process = None
    server = None
    try:
        (temp / "bin").mkdir()
        (temp / "run").mkdir()
        fake = temp / "bin/fake-mihomo"
        fake.write_text(FAKE_MIHOMO)
        fake.chmod(0o755)
        urls = [GENERIC, "https://www.google.com/generate_204"]
        delays = {}
        for node in parsed_names:
            for url in urls:
                delays[node + "|" + url] = 0
        (temp / "delays.json").write_text(json.dumps(delays, ensure_ascii=False))
        (temp / "connections.json").write_text("[]")

        class SubscriptionHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = subscription(names)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.HTTPServer(("127.0.0.1", 18080), SubscriptionHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        environment = os.environ.copy()
        environment.update({
            "SUB_URL": "http://127.0.0.1:18080/subscription",
            "DATA_DIR": str(temp),
            "MIHOMO_BIN": str(fake),
            "PROXY_PORT": "17890",
            "REDIR_PORT": "17892",
            "CONTROL_PORT": "17893",
            "CONTROLLER_PORT": "19090",
            "DNS_PORT": "11053",
            "REFRESH_MINUTES": "0",
            "CONNECTION_POLL_INTERVAL_SECONDS": "1",
            "NODE_CHECK_INTERVAL_SECONDS": "1",
            "TARGET_CHECK_INTERVAL_SECONDS": "1",
            "PROBE_INTERVAL_SECONDS": "2",
            "DOMAIN_ROTATE_INTERVAL_SECONDS": "1",
            "DOMAIN_STATS_MIN_CONNECTIONS": "1",
            "PROBE_TIMEOUT_MS": "500",
            "FAKE_STATE_DIR": str(temp),
            "FAKE_CONTROLLER_PORT": "19090",
        })
        log = open(temp / "wrapper.log", "w")
        process = subprocess.Popen(
            [str(BINARY)],
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        time.sleep(3)
        for url in urls:
            delays[parsed_names[2] + "|" + url] = 40
        (temp / "delays.json").write_text(json.dumps(delays, ensure_ascii=False))
        wait_for(
            lambda: api(17893, "GET", "/v1/stats")["proxy_node"] == parsed_names[2],
            seconds=25,
        )
        selections = json.loads((temp / "selections.json").read_text())
        assert selections.get("PROXY") == "ALL_NODES", selections
        assert selections.get("ALL_NODES") == parsed_names[2], selections
        print("[ok] fallback to ALL_NODES recovers when Europe candidates are dead")
        print("PASS: fallback integration checks")
    except Exception:
        if (temp / "wrapper.log").exists():
            print("\n--- wrapper log ---\n" + (temp / "wrapper.log").read_text())
        raise
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(temp)


if __name__ == "__main__":
    main()
    fallback_test()
