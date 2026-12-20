"""Test the optional HTTPS profile from inside a disposable Compose network."""

import hashlib
import http.client
import inspect
import json
import socket
import ssl
import sys
import tempfile
from pathlib import Path


def probe():
    # Runs inside the test API container. Use the public CA, never its key.
    spec = json.load(sys.stdin)
    tls = ssl.create_default_context(cadata=spec["ca"])
    host = spec["host"]

    def request(path, payload=None, session=""):
        conn = http.client.HTTPSConnection(host, context=tls, timeout=5)
        with socket.create_connection(("portal", 8443), timeout=5) as sock:
            conn.sock = tls.wrap_socket(sock, server_hostname=host)
            try:
                conn.request(
                    "GET" if payload is None else "POST",
                    path,
                    body=json.dumps(payload) if payload is not None else None,
                    headers={
                        "Origin": "https://" + host,
                        "Content-Type": "application/json",
                        "Cookie": session,
                        "X-Forwarded-For": "192.168.10.20",
                    },
                )
                response = conn.getresponse()
                return response.status, response.getheader("Set-Cookie", ""), response.read()
            finally:
                conn.close()

    if spec["admin"]:
        assert request("/")[0] == 200
        status, cookie, _ = request("/api/v1/login", spec["credentials"])
        assert status == 200 and "secure" in cookie.lower()
        status, _, body = request("/api/v1/pairings", session=cookie.split(";", 1)[0])
        assert (
            status == 200
            and json.loads(body)["root_sha256"] == hashlib.sha256(spec["ca"].encode()).hexdigest()
        )
    else:
        assert request("/")[0] == 403
        assert request("/api/v1/session")[0] == 403
        assert request("/api/v1/ingest")[0] == 403
        assert request("/api/v1/ingest", [])[0] == 401
        assert request("/api/v1/sensor/preflight", {"hostname": "lab"})[0] == 401
        device = {"hostname": "lab", "version": "3.1.1"}
        assert request("/api/v1/sensor/pair", device)[0] == 401
        assert request("/api/v1/pairings")[0] == 403
        assert request("/api/v1/enrollment-kit")[0] == 403
        assert request("/api/v1/sensor/enroll", dict(device, credential="ps_" + "a" * 43))[0] == 401
        assert (
            request(
                "/api/v1/sensor/enrollment-status", {"hostname": "lab", "status": "configured"}
            )[0]
            == 401
        )
        assert (
            request("/api/v1/sensor/check-in", dict(device, service="running", managed=True))[0]
            == 401
        )
        assert request("/api/v1/endpoint-rules", {})[0] == 403
        assert request("/api/v1/sensor/sync", {"hostname": "lab", "version": "3.1.1"})[0] == 401


def check(compose, env, credentials):
    env.update(
        PANOPTIC_BIND_IP="192.168.10.10",
        PANOPTIC_HOST="",
        PANOPTIC_ADMIN_NET="192.168.10.20",
        PANOPTIC_SENSOR_NET="",
    )
    env["COMPOSE_FILE"] += ":compose.https.yaml"
    config = json.loads(compose("config", "--format", "json", capture=True))["services"]
    assert config["portal"]["ports"][0]["host_ip"] == env["PANOPTIC_BIND_IP"]
    assert config["panoptic"]["environment"]["PANOPTIC_ORIGIN"] == "https://192.168.10.10"
    # Never publish the test HTTPS listener. Keep the backend port on loopback.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "internal.yaml"
        path.write_text("services:\n  portal:\n    ports: !reset []\n")
        env["COMPOSE_FILE"] += ":" + str(path)
        try:
            services = json.loads(compose("config", "--format", "json", capture=True))["services"]
            assert not services["portal"].get("ports")
            ca = None
            for admin in [True, False]:
                if not admin:
                    env.update(
                        PANOPTIC_HOST="console.home.arpa", PANOPTIC_ADMIN_NET="192.168.10.20"
                    )
                compose("up", "-d", "--wait", "panoptic")
                client_ip = (
                    compose(
                        "exec",
                        "-T",
                        "panoptic",
                        "python",
                        "-c",
                        "import socket; print(socket.gethostbyname(socket.gethostname()))",
                        capture=True,
                    )
                    .decode()
                    .strip()
                )
                env["PANOPTIC_ADMIN_NET" if admin else "PANOPTIC_SENSOR_NET"] = client_ip
                compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "90", "portal")
                root = compose(
                    "exec",
                    "-T",
                    "portal",
                    "cat",
                    "/data/caddy/pki/authorities/local/root.crt",
                    capture=True,
                ).decode()
                assert not ca or ca == root
                ca = root
                compose(
                    "exec", "-T", "panoptic", "python", "-m", "server.portal", data=root.encode()
                )
                spec = dict(
                    admin=admin,
                    host=env["PANOPTIC_HOST"] or env["PANOPTIC_BIND_IP"],
                    ca=ca,
                    credentials=credentials if admin else None,
                )
                code = (
                    "import hashlib, http.client, json, socket, ssl, sys\n"
                    + inspect.getsource(probe)
                    + "\nprobe()"
                )
                compose(
                    "exec", "-T", "panoptic", "python", "-c", code, data=json.dumps(spec).encode()
                )
            print("HTTPS login, DNS and IP trust, persistent CA and sensor isolation passed.")
        finally:
            # Leave the portal in the project for the smoke runner to tear down.
            env["COMPOSE_FILE"] = env["COMPOSE_FILE"].removesuffix(":" + str(path))
