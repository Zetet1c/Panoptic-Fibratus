#!/usr/bin/env python3
"""Run after the web build with Playwright, PyYAML, Chromium and the server dependencies.

On Linux, use PANOPTIC_PYTHON for a separate server interpreter and CHROMIUM for
a system browser. Only a disposable loopback instance receives generated data.
"""

import base64
import gzip
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import yaml
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
HOST = "win11.lab.example"
RULE = "Notepad process created"
POLICY = "Browser test policy"
LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@contextmanager
def local_server(data, tls=False):
    # Hand off an already bound socket to avoid races between parallel runs.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        fd = listener.fileno()
        command = [
            os.getenv("PANOPTIC_PYTHON", sys.executable),
            "-m",
            "uvicorn",
            "server.main:app",
            "--fd",
            str(fd),
            "--no-access-log",
            "--log-level",
            "warning",
        ]
        env = dict(os.environ, PANOPTIC_DATA=str(data), PANOPTIC_DEMO="0", PANOPTIC_ORIGIN="")
        if tls:
            cert, key = data / "local.crt", data / "local.key"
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
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                stderr=subprocess.PIPE,
            )
            command.extend(["--ssl-keyfile", str(key), "--ssl-certfile", str(cert)])
            url = url.replace("http:", "https:")
            env["PANOPTIC_ORIGIN"] = url
        process = subprocess.Popen(command, pass_fds=(fd,), cwd=ROOT, env=env)
        try:
            opener = LOCAL
            if tls:
                import ssl

                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({}),
                    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cert)),
                )
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("Test server failed to start")
                try:
                    with opener.open(url + "/api/v1/health", timeout=1):
                        break
                except urllib.error.URLError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Timed out waiting for test server")
            yield url
        finally:
            process.terminate()
            process.wait(timeout=10)


def ingest(url, config):
    assert config["forward"] is False
    http = config["output"]["http"]
    assert http["endpoints"] == ["https://panoptic.example/api/v1/ingest"]
    token = base64.b64encode((http["username"] + ":" + http["password"]).encode()).decode()
    batch = [
        {
            "host": HOST,
            "name": "CreateProcess",
            "category": "process",
            "timestamp": datetime.now(UTC).isoformat(),
            "ps": {"pid": 222, "name": "notepad.exe", "parent": {"name": "explorer.exe"}},
            "meta": {"rule.name": RULE, "severity": "low"},
        }
    ]
    # Test Basic + gzip against loopback. The Windows TLS path requires a separate test.
    request = urllib.request.Request(
        url + "/api/v1/ingest",
        data=gzip.compress(json.dumps(batch).encode()),
        headers={
            "Authorization": "Basic " + token,
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        },
    )
    with LOCAL.open(request, timeout=5) as response:
        assert json.load(response)["accepted"] == 1


def endpoint_management(page, url):
    sidebar = page.get_by_role("navigation", name="Console")
    views = page.get_by_role("navigation", name="Endpoint views")
    dialog = page.get_by_role("dialog")
    main = page.get_by_role("main")

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    def tab(label):
        views.get_by_role("link", name=label).click()

    def inventory():
        sidebar.get_by_role("link", name="All endpoints").click()

    other = "win12.lab.example"
    outside_search = "other.lab.example"
    for name in (other, outside_search):
        assert page.request.post(
            url + "/api/v1/endpoints", data={"hostname": name, "origin": "https://panoptic.example"}
        ).ok
    inventory()
    click("Columns")
    dialog.get_by_role("checkbox", name="IP address").check()
    click("Done")
    expect(dialog).not_to_be_visible()
    excluded = page.get_by_role("button", name=outside_search, exact=True)
    expect(excluded).to_be_visible()
    search = page.get_by_role("searchbox", name="Search endpoints")
    search.fill("win1")
    search.press("Enter")
    click("Hostname")
    expect(excluded).to_have_count(0)
    expect(page.get_by_role("columnheader", name="IP address")).to_be_visible()
    click(HOST)
    expect(main.get_by_role("heading", level=1)).to_have_text(HOST)
    expect(main.get_by_text("Recent activity", exact=True)).to_be_visible()
    click(RULE)
    expect(dialog).to_contain_text("notepad.exe")
    click("Close")
    tab("Detections")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    expect(page.get_by_role("combobox", name="Endpoints")).to_have_count(0)
    page.get_by_label("Severities", exact=True).select_option("low")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    click("Next endpoint")
    expect(main.get_by_role("heading", level=1)).to_have_text(other)
    expect(main.get_by_text("No matches.", exact=False)).to_be_visible()
    click("Clear all")
    expect(main.get_by_text("No detections received.", exact=False)).to_be_visible()
    click("Previous endpoint")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    tab("Activity")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    tab("Detection rules")
    expect(page.get_by_role("combobox", name="Target")).to_have_count(0)
    page.get_by_label("Rule filter").select_option("Custom")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    tab("Policies")
    expect(main.get_by_role("link", name=POLICY + " · v2")).to_be_visible()
    click("Edit assignment")
    dialog.get_by_label("Administrative notes").fill("Review the device")
    click("Save changes")
    expect(dialog).not_to_be_visible()
    tab("Overview")
    expect(main.get_by_text("Review the device")).to_be_visible()
    tab("Sensor health")
    expect(main.get_by_role("heading", name="Service and check-ins")).to_be_visible()
    tab("History")
    expect(main.get_by_text("Endpoint updated", exact=True).first).to_be_visible()
    expect(main.get_by_text("Telemetry received", exact=True)).to_be_visible()
    main.get_by_role("link", name="Back to all endpoints").click()
    expect(search).to_have_value("win1")
    expect(excluded).to_have_count(0)
    assert "sort=hostname" in page.url and "order=asc" in page.url
    click("Investigation")
    page.reload()
    expect(sidebar.get_by_role("button", name="Investigation", exact=True)).to_have_attribute(
        "aria-expanded", "false"
    )
    expect(page.get_by_role("columnheader", name="IP address")).to_be_visible()
    click("Investigation")
    page.keyboard.press("Control+k")
    cmd = dialog.get_by_role("combobox", name="Search")
    cmd.fill(HOST)
    expect(dialog.get_by_role("option", name=HOST, exact=True)).to_have_attribute(
        "aria-selected", "true"
    )
    cmd.press("Enter")
    expect(main.get_by_role("heading", level=1)).to_have_text(HOST)
    page.set_viewport_size({"width": 390, "height": 844})
    expect(views).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
    click("Open navigation")
    sidebar.get_by_role("link", name="Sensor health").click()
    click(HOST)
    expect(main.get_by_role("heading", name="Service and check-ins")).to_be_visible()
    page.set_viewport_size({"width": 1280, "height": 800})
    print("Device views, filter isolation, mobile navigation and keyboard host search passed.")


def exercise(page, url, data):
    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    def nav(name):
        page.get_by_role("link", name=name, exact=True).click()

    page.set_default_timeout(8000)
    errors = []
    page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
    page.goto(url)
    password = secrets.token_urlsafe(24)
    page.locator("input[name=token]").fill((data / "setup-token").read_text().strip())
    for action in ("Create administrator", "Sign in"):
        page.locator("input[name=username]").fill("browser-test")
        page.locator("input[name=password]").fill(password)
        click(action)
        expect(page.get_by_role("link", name="Dashboard")).to_be_visible()
        if action == "Create administrator":
            click("Account")
            click("Sign out")
    print("Administrator setup, logout and login passed.")

    dialog = page.get_by_role("dialog")
    nav("Sensor enrollment")
    expect(page.get_by_text("Set up a trusted HTTPS address")).to_be_visible()
    click("Advanced · Tokens & adoption")
    expect(page.get_by_role("button", name="Create token")).to_be_disabled()
    nav("All endpoints")
    click("Add endpoint")
    page.get_by_label("Windows hostname").fill(HOST)
    page.get_by_label("HTTPS address reachable from Windows").fill("https://panoptic.example")
    click("Generate configuration")
    with page.expect_download() as download:
        click("Download YAML")
    config = yaml.safe_load(download.value.path().read_text())
    ingest(url, config)
    click("Verify connection")
    expect(dialog.get_by_role("status")).to_contain_text("Traffic received")
    click("Close")
    nav("Telemetry")
    expect(page.get_by_role("heading", name="Telemetry", exact=True)).to_be_visible()
    expect(page.get_by_role("table")).to_contain_text(RULE)
    nav("Detection feed")
    expect(page.get_by_role("heading", name="Detection feed", exact=True)).to_be_visible()
    expect(page.get_by_role("table")).to_contain_text(RULE)
    search = page.get_by_role("searchbox")
    search.fill("nonexistent.example")
    search.press("Enter")
    expect(page.get_by_text("No matches.", exact=False)).to_be_visible()
    search.fill("notepad.exe")
    search.press("Enter")
    click(RULE)
    dialog.get_by_role("combobox", name="Status").select_option("Investigating")
    click("Save triage")
    expect(dialog.get_by_text("Investigating", exact=True).first).to_be_visible()
    dialog.get_by_label("Investigation note").fill("Test evidence reviewed")
    click("Add note")
    expect(dialog.get_by_text("Test evidence reviewed", exact=True)).to_be_visible()
    click("Close")
    print("Enrollment, generated configuration, batch ingestion, feed, search and triage passed.")

    nav("Live activity")
    click(RULE)
    expect(dialog).to_contain_text("notepad.exe")
    expect(dialog.get_by_role("button", name="Inspect evidence")).to_be_visible()
    click("Start session")
    dialog.get_by_label("Reason").fill("Verify the editor detection")
    click("Start session")
    expect(page.get_by_text("Verify the editor detection")).to_be_visible()
    click("Alerts")
    expect(page.get_by_role("table")).to_contain_text(RULE)
    click("Unpin record #1")
    click("Pin record #1")
    page.get_by_label("Session note").fill("Editor launch confirmed")
    click("Add note")
    expect(page.get_by_text("Editor launch confirmed", exact=True)).to_be_visible()
    click("End session")
    click("Confirm end")
    expect(page.get_by_text("This session has ended.", exact=False)).to_be_visible()
    with page.expect_download() as report:
        click("Export JSON")
    investigation = json.loads(report.value.path().read_text())
    assert investigation["state"] == "closed" and investigation["pins"][0]["name"] == RULE
    assert "raw" not in investigation["pins"][0]
    nav("Investigation sessions")
    expect(page.get_by_role("table")).to_contain_text("Verify the editor detection")
    print("Investigation query, pin, note, closure and JSON export passed.")
    nav("Detection rules")
    click("New rule")
    click("Validate")
    expect(dialog.get_by_role("status")).to_contain_text("Valid structure")
    click("Publish rule")
    click(RULE)
    source = page.get_by_label("Rule YAML")
    source.fill(source.input_value().replace("1.0.0", "1.0.1"))
    click("Publish rule")
    expect(page.get_by_role("table")).to_contain_text("v2")
    nav("Detection policies")
    click("New policy")
    page.get_by_label("Policy name").fill(POLICY)
    dialog.get_by_role("checkbox").check()
    click("Publish policy")
    click(POLICY)
    dialog.get_by_label("Description").fill("Second revision")
    click("Publish policy")
    expect(page.get_by_role("table")).to_contain_text("v2")
    click(POLICY)
    expect(dialog.get_by_label("Description")).to_have_value("Second revision")
    expect(dialog.get_by_role("checkbox")).to_be_checked()
    click("Close")
    assert page.request.patch(url + "/api/v1/endpoints", data={"ids": [1], "policy_id": 1}).ok
    nav("Endpoint rules")
    page.get_by_role("combobox", name="Target").select_option(label=HOST)
    page.get_by_label("Rule filter").select_option("Custom")
    expect(page.get_by_text("Inventory only", exact=True)).to_have_count(0)
    click("Enable v2")
    click("Save rule change")
    expect(page.get_by_role("status")).to_contain_text("Saved for")
    click("Inherit")
    click("Save rule change")
    expect(page.get_by_role("button", name="Inherit")).to_have_count(0)
    page.get_by_label("Rule filter").select_option("Built-in")
    expect(page.get_by_role("cell", name="Response action", exact=True).first).to_be_visible()
    nav("Deployments")
    expect(page.get_by_role("heading", name="Policy deployments", exact=True)).to_be_visible()
    table = page.get_by_role("table")
    expect(table).to_contain_text(POLICY)
    for action, submit in [
        ("latest", "Follow latest"),
        ("pin", "Pin revision"),
        ("clear", "Request clear"),
    ]:
        page.get_by_label("Select " + HOST, exact=True).check()
        click("Configure delivery")
        dialog.get_by_label("Delivery preference").select_option(action)
        if action == "pin":
            dialog.get_by_role("combobox", name="Published revision", exact=True).select_option("1")
        click(submit)
        expect(dialog).not_to_be_visible()
        expect(table).to_contain_text("pending", ignore_case=True)
        expect(table).to_contain_text(
            {"latest": "Follow latest", "pin": "Pinned", "clear": "Delivery disabled"}[action]
        )
    print("Live record review, follow, pin and clear requests passed.")
    endpoint_management(page, url)
    page.goto(url + "/api/docs")
    expect(page.locator(".opblock-summary-path").first).to_be_visible(timeout=12000)
    expect(page.get_by_text("/api/v1/alerts", exact=True).first).to_be_visible()
    assert not errors, f"Uncaught browser errors: {len(errors)}"
    print("Rule validation, rule and policy publication and revision passed.")


def enrollment(page, url, data):
    def click(label):
        page.get_by_role("button", name=label, exact=True).click()

    page.set_default_timeout(8000)
    page.goto(url)
    page.locator("input[name=token]").fill((data / "setup-token").read_text().strip())
    page.locator("input[name=username]").fill("owner")
    page.locator("input[name=password]").fill(secrets.token_urlsafe(24))
    click("Create administrator")
    click("Enroll sensor")
    expect(page.get_by_role("button", name="Download Windows kit")).to_be_enabled()
    expect(page.get_by_text("Waiting for a Windows device")).to_be_visible()
    payload = {"hostname": HOST, "version": "3.1.1"}
    headers = {"Authorization": "Bearer pa_" + secrets.token_urlsafe(32)}

    def poll():
        result = page.request.post(url + "/api/v1/sensor/pair", data=payload, headers=headers)
        assert result.ok
        return result.json()

    code = poll()["code"]
    device = page.locator(".pairing-request").filter(has_text=HOST)
    expect(device).to_be_visible(timeout=12000)
    expect(device).not_to_contain_text(code)
    device.get_by_label("8-digit code", exact=True).fill(code)
    device.get_by_role("button", name="Approve", exact=True).click()
    expect(device).to_contain_text("Waiting for registration")
    assert poll()["approved"]
    print("Guided Windows pairing over HTTPS passed.")
    click("Advanced · Tokens & adoption")
    click("Already sending to Panoptic")
    expect(page.locator(".enrollment-steps pre")).to_contain_text("-adopt")
    click("New Windows host")
    expect(page.locator(".enrollment-steps pre")).not_to_contain_text("-adopt")
    click("Create token")
    page.get_by_label("Token name").fill("Lab pilot")
    click("Generate token")
    secret = page.get_by_label("Enrollment token", exact=True)
    expect(secret).to_have_attribute("type", "password")
    click("Reveal token")
    expect(secret).to_have_attribute("type", "text")
    click("Done")
    expect(secret).to_have_count(0)
    click("Lab pilot")
    page.get_by_role("dialog").get_by_role("button", name="Revoke token").click()
    click("Confirm revocation")
    expect(page.get_by_role("table")).to_contain_text("revoked")
    print("HTTPS token issuance, reveal, dismissal and revocation passed.")


def main():
    if not (ROOT / "web/dist/index.html").exists():
        raise SystemExit("Build the console first with npm run build in web/")
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as playwright:
        data = Path(directory)
        with local_server(data) as url:
            browser = playwright.chromium.launch(
                executable_path=os.getenv("CHROMIUM") or shutil.which("chromium")
            )
            try:
                exercise(browser.new_page(), url, data)
                with tempfile.TemporaryDirectory() as secure:
                    with local_server(Path(secure), tls=True) as origin:
                        # Only this isolated browser context connects to a disposable self-signed loopback server.
                        page = browser.new_page(ignore_https_errors=True)
                        try:
                            enrollment(page, origin, Path(secure))
                        finally:
                            page.context.close()
            finally:
                browser.close()


if __name__ == "__main__":
    main()
