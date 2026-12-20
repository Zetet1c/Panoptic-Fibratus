"""Exercise the native Go client against a disposable HTTPS Panoptic instance on Linux."""

import http.cookiejar
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULE = """name: Editor opened
id: b1d80949-0b0c-4297-aef1-5ee6f7df379a
version: 1.0.0
condition: evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
min-engine-version: 3.1.1
severity: low
"""


def verify(data, origin, cert, process):
    browser = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cert)),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )

    def api(path, payload=None):
        request = urllib.request.Request(
            origin + "/api/v1/" + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Content-Type": "application/json", "Origin": origin},
        )
        with browser.open(request, timeout=3) as response:
            return json.load(response)

    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("Test server exited")
        try:
            api("health")
            break
        except urllib.error.URLError:
            time.sleep(0.1)
    else:
        raise RuntimeError("Test server did not start")
    api(
        "setup",
        {
            "username": "owner",
            "password": secrets.token_urlsafe(24),
            "token": (data / "setup-token").read_text().strip(),
        },
    )
    api("rules", {"source": RULE, "publish": True})
    api("policies", {"name": "Lab", "rules": {"1": 1}, "publish": True})
    host = api("endpoints", {"hostname": "lab.example", "origin": origin, "policy_id": 1})
    api("deployments", {"ids": [host["id"]], "enabled": True})
    env = dict(
        os.environ,
        SSL_CERT_FILE=str(cert),
        PANOPTIC_TEST_ORIGIN=origin,
        PANOPTIC_TEST_TOKEN=host["token"],
    )
    subprocess.run(
        ["go", "test", "-count=1", "-v", "./..."],
        cwd=ROOT / "native/client",
        env=env,
        check=True,
        timeout=180,
    )
    result = api(f"deployments/{host['id']}")
    assert result["state"] == "current" and result["observed_version"] == 1
    print("Verified HTTPS offer and acknowledgment")
    env["PANOPTIC_TEST_TOKEN"] = api("enrollment-tokens", {"name": "Contract", "policy_id": 1})[
        "token"
    ]
    code = data / "pair-test"
    env["PANOPTIC_TEST_PAIR"] = str(code)
    with subprocess.Popen(
        ["go", "test", "-timeout=150s", "-count=1", "-v", "./..."], cwd=ROOT / "enroll", env=env
    ) as tests:
        try:
            for _ in range(1500):
                if code.exists() and code.stat().st_size == 8:
                    break
                if tests.poll() is not None:
                    raise RuntimeError("Go tests ended before pairing")
                time.sleep(0.1)
            request = api("pairings")["items"][0]
            assert request["hostname"] == "paired.example" and request["state"] == "pending"
            api(f"pairings/{request['id']}/approve", {"code": code.read_text()})
            assert tests.wait(timeout=150) == 0
        finally:
            if tests.poll() is None:
                tests.terminate()
    paired = api("pairings")["items"][0]
    assert (
        paired["state"] == "configured"
        and paired["managed"]
        and paired["checked"]
        and not paired["last_seen"]
    )
    print("Verified interactive pairing and quiet sensor check-in over HTTPS")
    assert api("telemetry?q=stock.example")["total"] == 1
    assert api("endpoint-rules?target=2")["sensors"][0]["service"] == "running"
    print("Verified enrollment, check-in and detection receipt over HTTPS")


def main():
    with tempfile.TemporaryDirectory() as folder, socket.socket() as listener:
        data = Path(folder)
        cert, key = data / "test.crt", data / "test.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ],
            check=True,
            stderr=subprocess.PIPE,
        )
        listener.bind(("127.0.0.1", 0))
        origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
        fd = listener.fileno()
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "server.main:app",
                "--fd",
                str(fd),
                "--ssl-keyfile",
                str(key),
                "--ssl-certfile",
                str(cert),
                "--no-access-log",
            ],
            cwd=ROOT,
            pass_fds=(fd,),
            env=dict(
                os.environ, PANOPTIC_DATA=str(data), PANOPTIC_DEMO="0", PANOPTIC_ORIGIN=origin
            ),
        )
        try:
            verify(data, origin, cert, process)
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    main()
