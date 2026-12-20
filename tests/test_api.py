"""Black-box API tests against the actual lifespan and fresh on-disk databases."""

import gzip
import json
import secrets
from contextlib import closing

import pytest
import yaml
from fastapi.testclient import TestClient

from server import core
from server.ingestion import MAX_BATCH
from server.main import app

API = "/api/v1/"
ORIGIN = "https://console.example.test"
HOST = "LAB-01.example.test"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("PANOPTIC_DATA", str(tmp_path))
    monkeypatch.setenv("PANOPTIC_DEMO", "0")
    monkeypatch.setenv("PANOPTIC_ORIGIN", ORIGIN)
    monkeypatch.setenv("PANOPTIC_RAW_DAYS", "7")
    monkeypatch.setenv("PANOPTIC_RETENTION_DAYS", "90")


def browser():
    return TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})


def credentials(username="owner"):
    return {"username": username, "password": secrets.token_urlsafe(24)}


def setup(client, account):
    token = app.state.token.read_text().strip()
    reply = client.post(API + "setup", json={**account, "token": token})
    assert reply.status_code == 200
    assert reply.json()["user"]["role"] == "admin"
    return reply


@pytest.fixture
def admin():
    with browser() as client:
        setup(client, credentials())
        yield client


def enroll(client, **overrides):
    body = {"origin": ORIGIN, "hostname": HOST, **overrides}
    response = client.post(API + "endpoints", json=body)
    assert response.status_code == 200
    return response.json()


def event(seq=1, **overrides):
    return {
        "seq": seq,
        "timestamp": core.now(),
        "host": HOST.lower(),
        "category": "process",
        "name": "CreateProcess",
        "ps": {"pid": 63, "ppid": 40, "name": "notepad.exe", "parent": {"name": "explorer.exe"}},
        "meta": {"rule.name": "Editor launched", "severity": "High", "technique.id": "T1204"},
        **overrides,
    }


def bearer(source):
    return {"Authorization": "Bearer " + source["token"]}


def send(client, source, *events):
    return client.post(API + "ingest", json=events, headers=bearer(source))


def test_setup_lifecycle_and_authentication():
    with browser() as client:
        assert client.get(API + "session").json()["setup"]
        assert client.get(API + "dashboard").status_code == 401
        token = app.state.token.read_text().strip()
        assert app.state.token.stat().st_mode & 0o077 == 0
        account = credentials()
        bad = {**account, "token": "invalid"}
        assert client.post(API + "setup", json=bad).status_code == 403
        headers = setup(client, account).headers["set-cookie"].lower()
        assert all(flag in headers for flag in ("httponly", "samesite=strict", "secure"))
        assert not app.state.token.exists()
        assert client.post(API + "setup", json={**account, "token": token}).status_code == 409
        assert client.post(API + "logout", json={}).json()["user"] is None
        assert client.get(API + "endpoints").status_code == 401
        assert client.post(API + "login", json=credentials()).status_code == 401
        assert client.post(API + "login", json=account).status_code == 200
        audit = client.get(API + "audit")
        assert "login.failed" in audit.text
        assert token not in audit.text and account["password"] not in audit.text
        with closing(core.connect(app.state.path)) as db:
            assert db.execute("select password from users").fetchone()[0].startswith("$argon2id$")
            assert db.execute("select hash from sessions").fetchone()[0] == core.digest(
                client.cookies["panoptic"]
            )


def test_origin_and_password_rotation(admin):
    account = credentials("observer")
    uid = admin.post(API + "users", json={**account, "role": "viewer"}).json()["id"]
    denied = admin.patch(
        API + f"users/{uid}", json={"role": "admin"}, headers={"Origin": "https://other.test"}
    )
    assert denied.status_code == 403
    # Share the application lifespan while keeping an independent cookie jar.
    viewer = browser()
    assert viewer.post(API + "login", json=account).json()["user"]["role"] == "viewer"
    assert viewer.get(API + "alerts").status_code == 200
    assert viewer.get(API + "audit").status_code == 403
    assert viewer.post(API + "groups", json={"name": "Test"}).status_code == 403
    assert viewer.patch(API + "alerts", json={"ids": [1], "status": "Resolved"}).status_code == 403
    rotated = credentials("observer")
    assert admin.patch(API + f"users/{uid}", json={"password": rotated["password"]}).is_success
    assert viewer.get(API + "alerts").status_code == 401
    assert viewer.post(API + "login", json=account).status_code == 401
    assert viewer.post(API + "login", json=rotated).status_code == 200
    assert admin.patch(API + f"users/{uid}", json={"disabled": True}).is_success
    assert viewer.get(API + "alerts").status_code == 401
    assert viewer.post(API + "login", json=rotated).status_code == 401
    viewer.close()


def test_read_only_key_scopes_and_revocation(admin):
    key = admin.post(API + "keys", json={"name": "Collector", "scopes": ["alerts"]}).json()
    auth = bearer(key)
    assert admin.get(API + "alerts", headers=auth).status_code == 200
    assert admin.get(API + "events", headers=auth).status_code == 403
    assert admin.get(API + "users", headers=auth).status_code == 403
    denied = admin.patch(API + "alerts", headers=auth, json={"ids": [1], "status": "Resolved"})
    assert denied.status_code == 403
    listing = admin.get(API + "keys")
    assert key["token"] not in listing.text
    assert listing.json()["items"][0]["last_used"]
    assert admin.post(API + f"keys/{key['id']}/revoke", json={}).is_success
    assert admin.get(API + "alerts", headers=auth).status_code == 401
    assert key["token"] not in admin.get(API + "audit").text


def test_native_gzip_basic_auth_deduplication_and_dashboard(admin):
    group = admin.post(API + "groups", json={"name": "Lab"}).json()
    source = enroll(admin, group_id=group["id"])
    output = yaml.safe_load(source["config"])["output"]["http"]
    assert output["endpoints"] == [ORIGIN + API + "ingest"]
    batch = [event(1), event(2)]
    reply = admin.post(
        API + "ingest",
        content=gzip.compress(json.dumps(batch).encode()),
        headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
        auth=(output["username"], output["password"]),
    )
    assert reply.json()["accepted"] == 2
    assert send(admin, source, *batch).json()["duplicates"] == 2
    endpoints = admin.get(API + "endpoints?activity=active")
    assert source["token"] not in endpoints.text and "token_hash" not in endpoints.text
    host = endpoints.json()["items"][0]
    assert host["group_name"] == "Lab" and host["health"] == "Unknown"
    assert host["alerts"] == 2 and host["last_alert"] and not host["last_event"]
    dashboard = admin.get(API + "dashboard").json()
    assert dashboard["alerts"] == dashboard["high"] == 2
    assert dashboard["active"] == 1 and dashboard["events"] == 0
    assert sum(row["alerts"] for row in dashboard["trend"]) == 2
    assert dashboard["rules"] == [{"name": "Editor launched", "count": 2}]
    assert dashboard["recent"][0]["raw"] == batch[1]
    assert admin.get(API + "events").json()["total"] == 0


def test_batch_rejection_is_atomic_and_bound_to_enrollment(admin):
    source = enroll(admin)
    assert admin.post(API + "ingest", json=[event()]).status_code == 401
    assert send(admin, source, event(), event(host="other.test")).status_code == 403
    assert send(admin, source, event(), event(meta={})).status_code == 422
    assert send(admin, source, event(), {}).status_code == 422
    assert admin.get(API + "alerts").json()["total"] == 0
    assert admin.get(API + "dashboard").json()["failures"] == 3
    url = API + f"endpoints/{source['id']}"
    assert admin.get(url).json()["health"] == "Degraded"
    rotated = admin.post(url + "/rotate", json={"origin": ORIGIN}).json()
    assert send(admin, source, event()).status_code == 401
    assert send(admin, rotated, event()).json()["accepted"] == 1
    assert admin.get(url).json()["health"] == "Unknown"


def test_gzip_size_limit(admin):
    source = enroll(admin)
    reply = admin.post(
        API + "ingest",
        headers={**bearer(source), "Content-Encoding": "gzip", "Content-Type": "application/json"},
        content=gzip.compress(b" " * (MAX_BATCH + 1)),
    )
    assert reply.status_code == 413
    assert admin.get(API + "alerts").json()["total"] == 0


def test_late_arrivals_and_incremental_polling(admin):
    source = enroll(admin)
    batch = [event(i, timestamp=core.now(2)) for i in range(3)]
    assert send(admin, source, *batch).json()["accepted"] == 3
    assert admin.get(API + "dashboard").json()["alerts"] == 0
    assert admin.get(API + "alerts?severity=low").json()["total"] == 0
    assert admin.get(API + "alerts", params={"since": core.now(1)}).json()["total"] == 0
    assert admin.get(API + "alerts", params={"since": batch[0]["timestamp"]}).json()["total"] == 3
    assert admin.get(API + "alerts?since=invalid").status_code == 422
    assert admin.get(API + "alerts?limit=501").status_code == 422
    assert admin.get(API + "alerts?q=NOTEPAD&severity=high").json()["total"] == 3
    key = admin.post(API + "keys", json={"name": "Poll", "scopes": ["alerts"]}).json()

    def poll(cursor):
        return admin.get(
            API + "alerts", params={"limit": 2, "cursor": cursor}, headers=bearer(key)
        ).json()

    first = poll(0)
    assert [r["raw"]["seq"] for r in first["items"]] == [0, 1]
    assert first["next_cursor"] == first["items"][-1]["id"]
    assert send(admin, source, event(3, timestamp=core.now(3))).json()["accepted"] == 1
    second = poll(first["next_cursor"])
    assert [r["raw"]["seq"] for r in second["items"]] == [2, 3]
    empty = poll(second["next_cursor"])
    assert empty["items"] == [] and empty["next_cursor"] == second["next_cursor"]


def test_analyst_triage_and_atomic_bulk_changes(admin):
    source = enroll(admin)
    assert send(admin, source, event()).is_success
    eid = admin.get(API + "alerts").json()["items"][0]["id"]
    account = credentials("caseworker")
    assert admin.post(API + "users", json={**account, "role": "analyst"}).is_success
    assert admin.post(API + "login", json=account).is_success
    assert admin.post(API + "keys", json={"name": "Log", "scopes": ["alerts"]}).status_code == 403
    invalid = {"ids": [eid, eid + 1], "status": "Resolved"}
    assert admin.patch(API + "alerts", json=invalid).status_code == 404
    url = API + f"events/{eid}"
    assert admin.get(url).json()["status"] == "New"
    changes = {"ids": [eid], "status": "Investigating", "assignee": "caseworker", "tags": ["lab"]}
    assert admin.patch(API + "alerts", json=changes).json()["updated"] == 1
    assert admin.post(url + "/comments", json={"body": "Reviewed locally"}).is_success
    detail = admin.get(url).json()
    assert detail["comments"][0]["username"] == "caseworker"
    assert detail["status"] == "Investigating" and detail["tags"] == ["lab"]
    assert admin.get(API + "alerts?assignee=caseworker").json()["total"] == 1


@pytest.mark.parametrize("previous", [1, 2, 3, 4])
def test_migration_idempotency_and_newer_database(tmp_path, previous):
    with closing(core.connect(tmp_path / "migration.db")) as conn:
        core.migrate(conn)
        conn.execute("insert into groups(name) values ('Lab')")
        conn.commit()
        tables = ["pairings"]
        if previous < 4:
            tables += ["rule_choices", "sensor_reports", "enrollments", "enrollment_tokens"]
        if previous < 3:
            tables += ["investigation_entries", "investigation_pins", "investigations"]
        if previous == 1:
            tables += ["offers", "deployment_history", "deployments"]
        else:
            conn.execute("insert into endpoints(hostname) values('test-v2')")
            conn.execute("insert into deployments(endpoint_id,enabled) values(1,1)")
        for table in tables:
            conn.execute(f"drop table {table}")
        if previous < 3:
            conn.execute("drop index endpoint_receipts")
        conn.execute(f"pragma user_version={previous}")
        conn.commit()
        core.migrate(conn)
        assert conn.execute("pragma user_version").fetchone()[0] == 5
        assert conn.execute("select count(*) from deployments").fetchone()[0] == int(previous >= 2)
        assert conn.execute("select count(*) from investigations").fetchone()[0] == 0
        core.migrate(conn)
        assert conn.execute("select name from groups").fetchone()[0] == "Lab"
        assert conn.execute("pragma foreign_key_check").fetchone() is None
        conn.execute("pragma user_version=999")
        with pytest.raises(RuntimeError, match="newer"):
            core.migrate(conn)
        assert conn.execute("pragma user_version").fetchone()[0] == 999


def test_demo_cannot_mix_data_or_credentials_with_production(monkeypatch):
    account = credentials()
    with browser() as prod:
        setup(prod, account)
        source = enroll(prod)
        assert send(prod, source, event()).is_success
        prod_path = app.state.path
    monkeypatch.setenv("PANOPTIC_DEMO", "1")
    with browser() as demo:
        assert app.state.path != prod_path
        assert demo.get(API + "session").json()["demo"]
        assert demo.get(API + "alerts").json()["total"] > 1
        assert demo.get(API + "endpoints", params={"q": HOST}).json()["total"] == 0
        assert send(demo, source, event()).status_code == 403
        assert (
            demo.post(API + "keys", json={"name": "Log", "scopes": ["alerts"]}).status_code == 403
        )
        assert demo.post(API + "login", json=account).status_code == 403
    monkeypatch.setenv("PANOPTIC_DEMO", "0")
    with browser() as prod:
        assert prod.get(API + "alerts").status_code == 401
        assert not prod.get(API + "session").json()["setup"]
        assert prod.post(API + "login", json=account).is_success
        assert prod.get(API + "alerts").json()["total"] == 1
        assert send(prod, source, event()).is_success


def test_receipt_based_retention_and_staleness(admin):
    detections = enroll(admin)
    telemetry = enroll(admin, hostname="raw.example.test", mode="raw")
    # A late event is new evidence when it reaches the server.
    assert send(admin, detections, event(timestamp=core.now(120))).is_success
    assert send(admin, telemetry, event(host="raw.example.test", meta={})).is_success
    core.prune(app.state)
    assert admin.get(API + "alerts").json()["total"] == 1
    raw = admin.get(API + "events?category=process").json()["items"][0]
    assert admin.post(API + f"events/{raw['id']}/comments", json={"body": "Lab"}).is_success
    with closing(core.connect(app.state.path)) as db, db:
        db.execute("update events set received=?", (core.now(8),))
        db.execute("update endpoints set last_seen=?", (core.now(8),))
    core.prune(app.state)
    assert admin.get(API + "alerts").json()["total"] == 1
    assert admin.get(API + "events").json()["total"] == 0
    assert admin.get(API + "endpoints?health=Stale").json()["total"] == 2
    with closing(core.connect(app.state.path)) as db, db:
        assert db.execute("select count(*) from comments").fetchone()[0] == 0
        db.execute("update events set received=?", (core.now(91),))
    core.prune(app.state)
    assert admin.get(API + "alerts").json()["total"] == 0
    assert admin.get(API + "endpoints").json()["total"] == 2


def test_setup_throttling_and_window_reset(monkeypatch):
    # Freeze only Panoptic's limiter clock, leaving the ASGI event loop untouched.
    from types import SimpleNamespace

    stamp = 120
    monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=lambda: stamp))
    with browser() as client:
        invalid = {**credentials(), "token": "invalid"}
        for _ in range(30):
            assert client.post(API + "setup", json=invalid).status_code == 403
        reply = client.post(API + "setup", json=invalid)
        assert reply.status_code == 429
        assert reply.headers["retry-after"] == "60"
        stamp += 60
        setup(client, credentials())


def test_validation_and_security_headers(admin):
    invalid = credentials()
    invalid["password"] = secrets.token_hex(4)
    reply = admin.post(API + "login", json=invalid)
    assert reply.status_code == 422
    assert invalid["password"] not in reply.text
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-frame-options"] == "DENY"
    assert reply.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in reply.headers["content-security-policy"]
    assert "max-age=" in reply.headers["strict-transport-security"]
    assert admin.post(API + "logout", data={"form": "value"}).status_code == 415
    assert admin.get(API + "dashboard").is_success


def test_event_size_limit_preserves_atomicity(admin):
    source = enroll(admin)
    oversized = event(2, extra="a" * (128 * 1024))
    assert send(admin, source, event(), oversized).status_code == 413
    assert admin.get(API + "alerts").json()["total"] == 0
    assert admin.get(API + "endpoints").json()["items"][0]["health"] == "Degraded"


def test_poll_contracts_and_authenticated_guide(admin):
    spec = admin.get("/api/openapi.json").json()
    for name in ["alerts", "events", "audit", "rules", "policies", "endpoints", "system"]:
        route = spec["paths"][API + name]["get"]
        assert {"PollingKey": []} in route["security"]
        assert route["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    guide = admin.get("/guide/INSTALLATION.md")
    assert 'id="private-https"' in guide.text and "<table>" in guide.text
    assert admin.get("/api/docs").is_success
    admin.post(API + "logout", json={})
    assert admin.get("/api/docs").status_code == 401
    assert admin.get("/guide/API.md").status_code == 401
