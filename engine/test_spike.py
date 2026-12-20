"""Windows engine contract checks using loopback only; never creates a TUN/VPN.

Run with Python 3.10+: python engine/test_spike.py --engine path/to/engine.exe
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


def exact(sock, length):
    data = b""
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise EOFError("flow closed")
        data += part
    return data


def flow(port, host="198.18.0.71"):
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    try:
        s.sendall(b"\x05\x01\x00")
        assert exact(s, 2) == b"\x05\x00"
        try:
            address = b"\x01" + socket.inet_aton(host)
        except OSError:
            try:
                address = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
            except OSError:
                address = b"\x03" + bytes([len(host)]) + host.encode()
        s.sendall(b"\x05\x01\x00" + address + struct.pack("!H", 80))
        reply = exact(s, 4)
        if reply[1] != 0:
            raise ConnectionError("SOCKS rejected flow")
        length = {1: 4, 4: 16}.get(reply[3])
        if length is None:
            length = exact(s, 1)[0]
        exact(s, length + 2)
        return s
    except BaseException:
        s.close()
        raise


def exchange(s):
    s.sendall(b"ping\n")
    data = b""
    while not data.endswith(b"\n"):
        data += exact(s, 1)
    return data.decode().strip()


def route(port, host="198.18.0.71"):
    with flow(port, host) as s:
        return exchange(s)


def birth_of(pid=None):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    if pid is None:
        handle = wintypes.HANDLE(-1)
    else:
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
    try:
        values = [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *[ctypes.byref(v) for v in values]):
            raise ctypes.WinError(ctypes.get_last_error())
        return str(values[0].dwHighDateTime << 32 | values[0].dwLowDateTime)
    finally:
        if pid is not None:
            kernel.CloseHandle(handle)


def birth():
    return birth_of()


def client(port):
    print(json.dumps({"pid": os.getpid(), "birth": birth(), "exe": sys.executable}), flush=True)
    held = None
    try:
        for line in sys.stdin:
            command = json.loads(line)
            if command == "hold":
                held = flow(port)
                answer = {"route": exchange(held), "sourcePort": str(held.getsockname()[1])}
            elif command == "existing":
                answer = exchange(held)
            else:
                answer = route(port, command)
            print(json.dumps(answer), flush=True)
    finally:
        if held:
            held.close()


class Marker(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            if not self.rfile.readline().startswith(b"CONNECT "):
                return
            while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                pass
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            while line := self.rfile.readline():
                self.wfile.write(self.server.marker + b"\n")
                self.wfile.flush()
        except (OSError, ConnectionError):
            pass


class MarkerServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def unused_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(engine):
    if sys.platform != "win32":
        raise RuntimeError("This spike's process attribution tests require Windows")
    servers, clients = [], []
    process = None
    socks, api_port = unused_port(), unused_port()
    secret = secrets.token_hex(32)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def api(path="/cloaklink/policy", method="GET", body=None, auth=secret, headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
        request_headers = {"Content-Type": "application/json"}
        if auth is not None:
            request_headers["Authorization"] = "Bearer " + auth
        request_headers.update(headers or {})
        request = urllib.request.Request(f"http://127.0.0.1:{api_port}{path}", data=data, method=method, headers=request_headers)
        try:
            response = opener.open(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            try:
                result = json.loads(raw) if raw else None
            except ValueError:
                result = raw.decode()
            return response.code, result

    revision = "0"

    def update(rules=(), default="direct"):
        nonlocal revision
        code, result = api(method="PUT", body={"baseRevision": revision, "default": default, "rules": list(rules)})
        assert code == 200, (code, result)
        assert result["revision"] == str(int(revision) + 1), result
        revision = result["revision"]
        assert api()[1] == result, "GET did not acknowledge the installed snapshot"
        return result

    def rule(identifier, action, **match):
        return {"id": identifier, "route": action, "match": match}

    def spawn():
        child = subprocess.Popen([sys.executable, "-u", str(Path(__file__).resolve()), "--client", str(socks)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        clients.append(child)
        return child, json.loads(child.stdout.readline())

    def ask(child, command="198.18.0.71"):
        child.stdin.write(json.dumps(command) + "\n")
        child.stdin.flush()
        return json.loads(child.stdout.readline())

    try:
        with tempfile.TemporaryDirectory(prefix="cloaklink-spike-test-") as directory:
            for label in ("direct", "vpn"):
                server = MarkerServer(("127.0.0.1", 0), Marker)
                server.marker = label.encode()
                threading.Thread(target=server.serve_forever, daemon=True).start()
                servers.append(server)
            config = {
                "log": {"level": "warn"},
                "inbounds": [{"type": "socks", "tag": "lan-socks", "listen": "127.0.0.1", "listen_port": socks}],
                "outbounds": [{"type": "http", "tag": label, "server": "127.0.0.1", "server_port": server.server_address[1]} for label, server in zip(("direct", "vpn"), servers)],
                "route": {
                    "rule_set": [{"type": "cloaklink", "tag": "cloaklink-live"}],
                    "rules": [
                        {"ip_version": 6, "rule_set": "cloaklink-live", "action": "reject"},
                        {"rule_set": "cloaklink-live", "action": "route", "outbound": "vpn"},
                    ],
                    "final": "direct",
                },
                "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{api_port}", "secret": secret}},
            }
            # Verify the capture-free Proxy mode config shape also parses with this engine.
            proxy_config = {
                "log": {"level": "warn"},
                "dns": {
                    "servers": [
                        {"type": "udp", "tag": "remote", "server": "1.1.1.1", "detour": "vpn"},
                        {"type": "udp", "tag": "local", "server": "192.0.2.53", "detour": "direct"},
                    ],
                    "rules": [{"domain_suffix": ["local", "lan", "home.arpa"], "server": "local"}],
                    "final": "remote",
                    "strategy": "ipv4_only",
                    "reverse_mapping": True,
                },
                "inbounds": [
                    {"type": "socks", "tag": "lan-socks", "listen": "192.0.2.10", "listen_port": 1080, "users": [{"username": "u", "password": "p"}]},
                    {"type": "http", "tag": "lan-http", "listen": "192.0.2.10", "listen_port": 8080, "users": [{"username": "u", "password": "p"}]},
                ],
                "outbounds": [
                    {"type": "direct", "tag": "direct", "bind_interface": "Ethernet", "domain_resolver": "local"},
                    {"type": "direct", "tag": "vpn", "bind_interface": "CloakLink VPN", "domain_resolver": "remote"},
                ],
                "route": {
                    "rule_set": [{"type": "cloaklink", "tag": "cloaklink-live"}],
                    "rules": [
                        {"ip_version": 6, "action": "reject"},
                        {"network": "udp", "action": "reject"},
                        {"source_ip_cidr": ["192.168.1.0/24"], "invert": True, "action": "reject"},
                        {"action": "sniff", "timeout": "300ms"},
                        {"rule_set": ["cloaklink-live"], "ip_version": 6, "action": "reject"},
                        {"rule_set": ["cloaklink-live"], "action": "route", "outbound": "vpn"},
                    ],
                    "final": "direct",
                },
                "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{api_port}", "secret": secret}},
            }
            proxy_config_path = Path(directory) / "proxy-config.json"
            proxy_config_path.write_text(json.dumps(proxy_config), encoding="utf-8")
            checked = subprocess.run([str(engine), "check", "-c", str(proxy_config_path)], capture_output=True, text=True)
            assert checked.returncode == 0, checked.stderr
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            log_path = Path(directory) / "engine.log"
            with log_path.open("w", encoding="utf-8") as log:
                process = subprocess.Popen([str(engine), "run", "-c", str(config_path)], stdout=log, stderr=log)
                try:
                    for _ in range(100):
                        try:
                            code, initial = api()
                            assert code == 200 and initial["revision"] == "0", (code, initial)
                            break
                        except OSError:
                            if process.poll() is not None:
                                raise RuntimeError(log_path.read_text())
                            time.sleep(0.05)
                    else:
                        raise TimeoutError("engine API not ready")
                    assert route(socks) == "vpn", "bootstrap policy must not default to Direct"
                    assert api(auth=None)[0] == api(auth="incorrect")[0] == 401
                    assert api(headers={"Origin": "https://example.com"})[0] == 403
                    assert api(path="/cloaklink/policy?token=" + secret, auth=None, headers={"Upgrade": "websocket"})[0] == 401
                    # The proxy engine's own process can never be attributed to a proxy client.
                    update([rule("engine-self-process", "vpn", process={"pid": process.pid, "birth": birth_of(process.pid)})])
                    assert route(socks) == "direct"
                    one, a = spawn()
                    two, b = spawn()
                    assert a["exe"] == b["exe"] and a["pid"] != b["pid"]
                    held_a, held_b = ask(one, "hold"), ask(two, "hold")
                    assert held_a["route"] == held_b["route"] == "direct"
                    update([rule("one-instance", "vpn", process={"pid": a["pid"], "birth": a["birth"]})])
                    assert ask(one) == "vpn" and ask(two) == route(socks) == "direct"
                    assert ask(one, "existing") == ask(two, "existing") == "direct"
                    # Verify the identity and old revision from engine flow metadata,
                    # against independent PID/GetProcessTimes and actual socket replies.
                    connections = api("/connections")[1]["connections"]
                    old = next(c for c in connections if c["metadata"]["sourcePort"] == held_a["sourcePort"])
                    assert old["metadata"]["processID"] == a["pid"]
                    assert old["metadata"]["processBirth"] == a["birth"]
                    assert old["metadata"]["cloaklink"] == {"revision": "1", "ruleId": "", "route": "direct"}
                    update([rule("wrong-birth", "vpn", process={"pid": a["pid"], "birth": str(int(a["birth"]) + 1)})])
                    assert ask(one) == ask(two) == "direct"
                    update([rule("exe", "vpn", exe=a["exe"].upper())])
                    assert ask(one) == ask(two) == "vpn"
                    update([rule("site", "vpn", process={"pid": a["pid"], "birth": a["birth"]}, wildcard="*.Example.com")])
                    assert ask(one, "deep.A.EXAMPLE.com.") == "vpn"
                    assert ask(two, "a.example.com") == ask(one, "example.com") == ask(one, "notexample.com") == "direct"
                    update([rule("exception", "direct", ipCidr="198.18.0.71/32"), rule("subnet", "vpn", ipCidr="198.18.0.0/24")])
                    assert route(socks) == "direct" and route(socks, "198.18.0.72") == "vpn" and route(socks, "198.18.1.72") == "direct"
                    update([rule("subnet-first", "vpn", ipCidr="198.18.0.0/24"), rule("shadowed", "direct", ipCidr="198.18.0.71/32")])
                    assert route(socks) == "vpn"
                    # A new held connection must preserve its user rule ID, not
                    # merely report the current policy's interpretation later.
                    fresh = flow(socks)
                    try:
                        assert exchange(fresh) == "vpn"
                        applied = revision
                        update(default="direct")
                        observed = next(c for c in api("/connections")[1]["connections"] if c["metadata"]["sourcePort"] == str(fresh.getsockname()[1]))
                        assert observed["metadata"]["cloaklink"] == {"revision": applied, "ruleId": "subnet-first", "route": "vpn"}
                        assert exchange(fresh) == "vpn" and route(socks) == "direct"
                    finally:
                        fresh.close()
                    stable = api()[1]
                    for invalid in (
                        b"{} {}", b"null", b'{"baseRevision":"1","default":"direct","unknown":true}',
                        json.dumps({"baseRevision": revision, "default": "direct", "rules": [rule("bad", "vpn", process={"pid": a["pid"], "birth": "0"})]}).encode(),
                        json.dumps({"baseRevision": revision, "default": "direct", "rules": [rule("same", "vpn", domain="a.example.com"), rule("same", "direct", domain="b.example.com")]}).encode(),
                        b" " * (1024 * 1024 + 1),
                    ):
                        assert api(method="PUT", body=invalid)[0] == 400
                        assert api()[1] == stable, "rejected request changed runtime"
                    assert api(method="PUT", body={"baseRevision": "0", "default": "vpn", "rules": []})[0] == 409
                    # Both writers use the same revision: exactly one may publish.
                    request = {"baseRevision": revision, "default": "direct", "rules": []}
                    with ThreadPoolExecutor(max_workers=2) as executor:
                        answers = list(executor.map(lambda _: api(method="PUT", body=request), range(2)))
                    assert sorted(code for code, _ in answers) == [200, 409], answers
                    revision = api()[1]["revision"]
                    # Every acknowledgement must be effective immediately; no sleeps.
                    for i in range(32):
                        selected, other, identity = (one, two, a) if i % 2 == 0 else (two, one, b)
                        update([rule("instance-" + str(i), "vpn", process={"pid": identity["pid"], "birth": identity["birth"]})])
                        assert ask(selected) == "vpn" and ask(other) == "direct"
                        assert ask(one, "existing") == ask(two, "existing") == "direct"
                    update(default="vpn")
                    try:
                        route(socks, "2001:db8::71")
                    except (ConnectionError, EOFError, OSError):
                        pass
                    else:
                        raise AssertionError("VPN-selected IPv6 was not blocked")
                    update(default="direct")
                    assert route(socks, "2001:db8::71") == "direct"
                    # Verify actual closure, not just the DELETE response code.
                    victim, control = flow(socks), flow(socks)
                    try:
                        assert exchange(victim) == exchange(control) == "direct"
                        tracked = next(c for c in api("/connections")[1]["connections"] if c["metadata"]["sourcePort"] == str(victim.getsockname()[1]))
                        assert api("/connections/" + tracked["id"], "DELETE")[0] == 204
                        try:
                            exchange(victim)
                        except (EOFError, ConnectionError, OSError):
                            pass
                        else:
                            raise AssertionError("targeted close left victim alive")
                        assert exchange(control) == ask(two, "existing") == "direct"
                    finally:
                        victim.close()
                        control.close()
                    update([rule("exited-instance", "vpn", process={"pid": b["pid"], "birth": b["birth"]})])
                    assert ask(two) == "vpn"
                    two.stdin.close()
                    two.wait(timeout=5)
                    replacement, c = spawn()
                    assert c["exe"] == b["exe"] and ask(replacement) == "direct"
                    assert process.poll() is None
                    print("PASS: authenticated acknowledged API; stale/invalid/concurrent writes; PID+birth and EXE isolation; ordered IP/wildcard intersections; immutable flow provenance; 32 no-wait live swaps; IPv6 guard; targeted close; unchanged engine process", flush=True)
                finally:
                    for child in clients:
                        if child.poll() is None:
                            child.stdin.close()
                            child.wait(timeout=5)
                    process.terminate()
                    process.wait(timeout=5)
                    process = None
            # A weak/absent secret must not expose the policy write endpoint,
            # even though upstream Clash API permits secretless controllers.
            for weak_secret in ("", "short"):
                config["experimental"]["clash_api"]["secret"] = weak_secret
                config_path.write_text(json.dumps(config), encoding="utf-8")
                with log_path.open("w", encoding="utf-8") as log:
                    process = subprocess.Popen([str(engine), "run", "-c", str(config_path)], stdout=log, stderr=log)
                    try:
                        for _ in range(100):
                            try:
                                assert api(auth=weak_secret)[0] == 404
                                break
                            except OSError:
                                if process.poll() is not None:
                                    raise RuntimeError(log_path.read_text())
                                time.sleep(0.05)
                        else:
                            raise TimeoutError("weak-secret engine not ready")
                    finally:
                        process.terminate()
                        process.wait(timeout=5)
                        process = None
            print("PASS: policy endpoint is disabled with absent/short controller secrets", flush=True)
    finally:
        if process is not None:
            process.terminate()
            process.wait(timeout=5)
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path)
    parser.add_argument("--client", type=int)
    args = parser.parse_args()
    if args.client is not None:
        client(args.client)
    elif args.engine is not None:
        run(args.engine.resolve())
    else:
        parser.error("--engine is required")
