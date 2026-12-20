"""Exercise the kit API and certificate export without GitHub or Docker."""

import hashlib
import io
import json
import os
import ssl
import subprocess
from contextlib import closing
from unittest.mock import MagicMock, call
from zipfile import ZipFile

import pytest
from test_api import API, ORIGIN, bearer, browser, credentials
from test_api import admin as admin
from test_api import isolated as isolated

from scripts import setup
from server import kit, portal
from server.main import app

KIT = API + "enrollment-kit"
BINARY = b"MZ-test-windows-installer"
DIGEST = hashlib.sha256(BINARY).hexdigest()
ASSET = "https://release-assets.githubusercontent.com/asset?signature=temporary"


def certificate(name):
    return subprocess.check_output(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            os.devnull,
            "-subj",
            f"/CN={name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]
    )


@pytest.fixture(scope="module")
def pem():
    return certificate("Caddy Local Authority - Test Root")


@pytest.fixture(autouse=True)
def github(monkeypatch):
    monkeypatch.delenv("PANOPTIC_PORTAL_ROOT", raising=False)
    monkeypatch.setattr(kit, "INSTALLER_HASH", DIGEST)
    connect = MagicMock()
    monkeypatch.setattr(kit, "HTTPSConnection", connect)
    kit.installer.cache_clear()
    yield connect
    kit.installer.cache_clear()


def reply(status, url="", body=BINARY):
    response = MagicMock(status=status)
    response.__enter__.return_value = response
    response.getheader.return_value = url
    response.read.return_value = body
    return response


def check_kit(response, root=b""):
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert "attachment" in response.headers["content-disposition"]
    assert "no-store" in response.headers["cache-control"]
    with ZipFile(io.BytesIO(response.content)) as archive:
        assert archive.namelist() == ["Panoptic-Enroll.exe", "panoptic.json"]
        assert archive.read("Panoptic-Enroll.exe") == BINARY
        assert json.loads(archive.read("panoptic.json")) == {
            "origin": ORIGIN,
            "root_pem": root.decode(),
        }


def test_kit_cache_and_trust_modes(admin, github, monkeypatch, tmp_path, pem):
    asset = reply(200)
    github.return_value.getresponse.side_effect = [reply(302, ASSET), asset]
    portal.mirror_root(tmp_path, pem)
    # An external proxy must ignore any left-over private portal CA.
    info = admin.get(API + "pairings").json()
    assert info["root_sha256"] == info["kit_error"] == ""
    assert info["installer_sha256"] == DIGEST
    github.assert_not_called()
    check_kit(admin.get(KIT, headers={"Host": "attacker.test"}))
    monkeypatch.setenv("PANOPTIC_PORTAL_ROOT", "1")
    info = admin.get(API + "pairings").json()
    assert info["root_sha256"] == hashlib.sha256(pem).hexdigest()
    assert info["kit_error"] == ""
    check_kit(admin.get(KIT), pem)
    assert [c.args[0] for c in github.call_args_list] == [
        "github.com",
        "release-assets.githubusercontent.com",
    ]
    headers = {"User-Agent": "Panoptic"}
    assert github.return_value.request.call_args_list == [
        call("GET", kit.INSTALLER.removeprefix("https://github.com"), headers=headers),
        call("GET", "/asset?signature=temporary", headers=headers),
    ]
    asset.read.assert_called_once_with(kit.MAX_INSTALLER + 1)


def test_kit_requires_admin_and_production_https(admin, github):
    with closing(browser()) as other:
        assert other.get(KIT).status_code == 401
        account = credentials("engineer")
        assert admin.post(API + "users", json={**account, "role": "engineer"}).is_success
        assert other.post(API + "login", json=account).is_success
        assert other.get(KIT).status_code == 403
    key = admin.post(API + "keys", json={"name": "Collector", "scopes": ["health"]}).json()
    assert admin.get(KIT, headers=bearer(key)).status_code == 403
    try:
        for origin in ("", "http://example.test", "https://example.test/?secret"):
            app.state.origin = origin
            assert admin.get(KIT).status_code == 403
        app.state.origin = ORIGIN
        app.state.demo = True
        assert admin.get(KIT).status_code == 403
    finally:
        app.state.origin, app.state.demo = ORIGIN, False
    github.assert_not_called()


def test_download_redirects_limits_and_retry(admin, github, monkeypatch):
    for location in (
        "http://release-assets.githubusercontent.com/asset",
        "https://release-assets.githubusercontent.com.attacker.test/",
        "https://user@objects.githubusercontent.com/",
        "https://objects.githubusercontent.com:444/",
        "file:///tmp/asset",
    ):
        github.return_value.getresponse.side_effect = [reply(302, location)]
        assert admin.get(KIT).status_code == 502
    github.return_value.getresponse.side_effect = [
        *[reply(302, ASSET) for _ in range(4)],
        reply(404),
        TimeoutError(ASSET),
        reply(200, body=b"tampered"),
        reply(200),
        reply(200),
    ]
    for _ in range(4):
        response = admin.get(KIT)
        assert response.status_code == 502 and "temporary" not in response.text
    monkeypatch.setattr(kit, "MAX_INSTALLER", len(BINARY) - 1)
    assert admin.get(KIT).status_code == 502
    monkeypatch.setattr(kit, "MAX_INSTALLER", len(BINARY))
    check_kit(admin.get(KIT))


def test_portal_fails_closed(admin, github, monkeypatch, tmp_path, pem):
    monkeypatch.setenv("PANOPTIC_PORTAL_ROOT", "1")
    path = tmp_path / portal.ROOT_FILE
    key = b"-----BEGIN TEST KEY-----\nsecret\n-----END TEST KEY-----\n"
    for data in (
        None,
        key,
        pem + key,
        key + pem,
        pem + pem,
        certificate("Unrelated Authority"),
        b"x" * 20000,
        ssl.DER_cert_to_PEM_cert(b"invalid").encode(),
    ):
        if data is not None:
            path.write_bytes(data)
        response = admin.get(KIT)
        assert response.status_code == 503 and "secret" not in response.text
        info = admin.get(API + "pairings").json()
        assert not info["root_sha256"] and "setup.py" in info["kit_error"]
    path.unlink()
    original = tmp_path / "unrelated"
    original.write_bytes(pem)
    path.symlink_to(original)
    assert admin.get(KIT).status_code == 503
    original.write_bytes(key)
    portal.mirror_root(tmp_path, pem)
    assert original.read_bytes() == key and portal.read_root(path) == pem
    github.assert_not_called()


def test_wizard_mirrors_only_validated_public_root(monkeypatch, tmp_path, pem):
    compose = MagicMock(return_value=pem)
    monkeypatch.setattr(setup, "ROOT", tmp_path)
    monkeypatch.setattr(setup, "compose", compose)
    path, digest = setup.export_root()
    assert path.read_bytes() == pem and digest == hashlib.sha256(pem).hexdigest()
    assert compose.call_args_list == [
        call(
            "exec",
            "-T",
            "portal",
            "cat",
            "/data/caddy/pki/authorities/local/root.crt",
            capture=True,
        ),
        call("exec", "-T", "panoptic", "python", "-m", "server.portal", data=pem),
    ]
    assert setup.export_root() == (path, digest)
    compose.reset_mock()
    path.unlink()
    path.symlink_to(tmp_path / "other")
    with pytest.raises(SystemExit, match="destination"):
        setup.export_root()
    assert not path.exists()
    compose.return_value = pem + b"-----BEGIN TEST KEY-----\n"
    with pytest.raises(SystemExit, match="root.crt"):
        setup.export_root()
    assert compose.call_count == 2
