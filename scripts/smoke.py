#!/usr/bin/env python3
"""Build and exercise production and demo in a disposable Compose project."""

import http.cookiejar
import json
import os
import secrets
import subprocess
import urllib.request
from pathlib import Path

import portal_smoke

PROJECT = "panoptic-smoke-" + secrets.token_hex(8)
PROD = "http://127.0.0.1:18800"
DEMO = "http://127.0.0.1:18801"
ENV = dict(
    os.environ,
    COMPOSE_FILE="compose.yaml",
    PANOPTIC_PORT="18800",
    PANOPTIC_DEMO_PORT="18801",
    PANOPTIC_ORIGIN="",
    PANOPTIC_RETENTION_DAYS="90",
    PANOPTIC_RAW_DAYS="7",
)


def compose(*args, capture=False, data=None):
    return subprocess.run(
        ["docker", "compose", "-p", PROJECT, "--profile", "demo", *args],
        env=ENV,
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        input=data,
    ).stdout


def client():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )


def api(browser, host, path, data=None):
    request = urllib.request.Request(
        host + "/api/v1/" + path,
        headers={"Origin": host, "Content-Type": "application/json"},
        data=None if data is None else json.dumps(data).encode(),
    )
    with browser.open(request, timeout=10) as response:
        return json.load(response)


def main():
    credentials = {"username": "smoke", "password": secrets.token_urlsafe(24)}
    try:
        compose("up", "--build", "-d", "--wait", "--wait-timeout", "90")
        prod, demo = client(), client()
        for browser, host in [(prod, PROD), (demo, DEMO)]:
            with browser.open(host, timeout=10) as page:
                assert b"panoptic" in page.read().lower()
            assert api(browser, host, "health")["status"] == "ok"
        assert api(prod, PROD, "session")["setup"]
        assert api(demo, DEMO, "session")["demo"]
        assert api(demo, DEMO, "alerts")["total"] > 0
        token = compose("exec", "-T", "panoptic", "cat", "/data/setup-token", capture=True)
        api(prod, PROD, "setup", dict(credentials, token=token.decode().strip()))
        assert api(prod, PROD, "alerts")["total"] == 0
        snapshot = compose(
            "exec", "-T", "panoptic", "python", "snapshot.py", "backup", capture=True
        )
        assert snapshot.startswith(b"SQLite format 3")
        # Restore on the empty tmpfs of a fresh container in the test project.
        compose(
            "run",
            "--rm",
            "-T",
            "--no-deps",
            "-e",
            "PANOPTIC_DATA=/tmp",
            "panoptic",
            "python",
            "snapshot.py",
            "restore",
            data=snapshot,
        )
        # Recreate the container to exercise the named volume.
        compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "90", "panoptic")
        session = api(client(), PROD, "login", credentials)
        assert session["user"]["role"] == "admin" and not session["demo"]
        print("Startup, first login, demo isolation, recovery and persistence checks passed.")
        portal_smoke.check(compose, ENV, credentials)
    finally:
        # The unique project name confines cleanup to volumes created by this run.
        compose("down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main()
