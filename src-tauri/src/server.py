"""Executed over authenticated SSH; only the CSR crosses to the server."""
import json
import re
import subprocess
import sys

request = json.load(sys.stdin)
container = request["container"]
if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container):
    raise ValueError("Invalid container name")


def docker(*args, data=None):
    return subprocess.check_output(
        ["docker", "exec", "-i", container, *args], input=data, timeout=45
    ).decode()


def read(path):
    return docker("cat", path).strip() + "\n"


base = "/opt/amnezia/openvpn/"
cloak = json.loads(read("/opt/amnezia/cloak/ck-config.json"))
if cloak.get("ProxyBook", {}).get("openvpn", [None])[0] != "tcp":
    raise ValueError("Expected a TCP OpenVPN entry in Cloak ProxyBook")
info = json.loads(subprocess.check_output(["docker", "inspect", container], timeout=15))[0]
bindings = info["NetworkSettings"]["Ports"].get("443/tcp") or []
if not bindings:
    raise ValueError("Cloak container has no published TCP 443 port")
config = read(base + "server.conf")
directives = {}
for line in config.splitlines():
    words = line.split()
    if words and not words[0].startswith(("#", ";", "<")):
        directives[words[0]] = words[1:]
if directives.get("proto", [""])[0] not in ("tcp", "tcp-server"):
    raise ValueError("Expected OpenVPN TCP transport")
if "tls-auth" not in directives or "tls-crypt" in directives:
    raise ValueError("This version supports Amnezia OpenVPN with tls-auth")
result = {
    "cloakPort": int(bindings[0]["HostPort"]),
    "container": container,
    "cipher": directives.get("cipher", ["AES-256-GCM"])[0],
    "dataCiphers": ":".join(directives.get("data-ciphers", ["AES-256-GCM"])),
    "auth": directives.get("auth", ["SHA256"])[0],
}
if request["action"] == "provision":
    client_id = request["clientId"]
    if not re.fullmatch(r"cloaklink-[a-f0-9]{32}", client_id):
        raise ValueError("Invalid client identity")
    csr = request["csr"]
    if not csr.startswith("-----BEGIN CERTIFICATE REQUEST-----") or len(csr) > 16384:
        raise ValueError("Invalid certificate request")
    exists = subprocess.run(
        ["docker", "exec", container, "test", "-f", base + "pki/issued/" + client_id + ".crt"],
        timeout=15,
    ).returncode == 0
    if not exists:
        path = base + "clients/" + client_id + ".req"
        docker("sh", "-c", 'umask 077; cat > "$1"', "sh", path, data=csr.encode())
        docker("sh", "-c", 'cd /opt/amnezia/openvpn && easyrsa import-req "$1" "$2"', "sh", path, client_id)
        docker("sh", "-c", 'cd /opt/amnezia/openvpn && EASYRSA_BATCH=1 easyrsa sign-req client "$1"', "sh", client_id)
    result.update(
        ca=read(base + "ca.crt"),
        cert=read(base + "pki/issued/" + client_id + ".crt"),
        tlsAuth=read(base + "ta.key"),
        publicKey=read("/opt/amnezia/cloak/cloak_public.key").strip(),
        uid=read("/opt/amnezia/cloak/cloak_bypass_uid.key").strip(),
    )
elif request["action"] != "inspect":
    raise ValueError("Unknown operation")
print(json.dumps(result))
