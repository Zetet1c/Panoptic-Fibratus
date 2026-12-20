"""Investigation sessions use scoped server records, operator identity and server time."""

from contextlib import closing, contextmanager
from datetime import datetime, timedelta

import pytest
from test_api import API, HOST, bearer, browser, credentials, enroll, event, send
from test_api import admin as admin
from test_api import isolated as isolated

from server import core
from server.main import app

ROOT = API + "investigations"
REASON = "Check synthetic case 124"
NOTE = "Reviewed the editor alert"
QUERY = {"view": "recent"}
PIN = {"event_id": 1, "pinned": True}


def ok(reply):
    assert reply.is_success, reply.text
    return reply.json()


def start(client, source, **options):
    return client.post(ROOT, json={"endpoint_id": source["id"], "reason": REASON, **options})


@contextmanager
def account(admin, name, role="analyst"):
    user = credentials(name)
    ok(admin.post(API + "users", json={**user, "role": role}))
    with closing(browser()) as client:
        ok(client.post(API + "login", json=user))
        yield client


@pytest.fixture
def source(admin):
    host = enroll(admin)
    ok(send(admin, host, event(ps={"name": "editor.exe", "cmdline": "private argument"})))
    return host


def test_record_review_history_and_export(admin, source):
    data = ok(start(admin, source, minutes=15))
    url = f"{ROOT}/{data['id']}"
    assert data["owner"] == "owner" and data["hostname"] == HOST
    assert data["host"]["mode"] == "detections" and data["host"]["last_seen"]
    assert not data["host"]["heartbeat"] and data["state"] == "active"
    duration = datetime.fromisoformat(data["expires"]) - datetime.fromisoformat(data["started"])
    assert abs(duration - timedelta(minutes=15)) < timedelta(seconds=1)
    query = ok(admin.post(url + "/query", json={"view": "alerts"}))
    assert [r["id"] for r in query["items"]] == [1]
    assert not {"command_line", "raw"} & query["items"][0].keys()
    assert query["history"][-1]["action"] == "query"
    for _ in range(2):
        pinned = ok(admin.post(url + "/pins", json=PIN))
        assert pinned["pin_count"] == 1 and pinned["pins"][0]["pinned_at"]
    unpinned = ok(admin.post(url + "/pins", json={**PIN, "pinned": False}))
    assert not unpinned["pins"] and unpinned["pin_count"] == 0
    ok(admin.post(url + "/pins", json=PIN))
    ok(admin.post(url + "/notes", json={"body": NOTE}))
    closed = ok(admin.post(url + "/close", json={}))
    assert closed["state"] == "closed" and closed["closed"]
    for path, body in [("query", QUERY), ("pins", PIN), ("notes", {"body": NOTE})]:
        assert admin.post(f"{url}/{path}", json=body).status_code == 409
    exported = admin.post(url + "/export", json={})
    history = ok(exported)["history"]
    assert history == closed["history"]
    assert [entry["action"] for entry in history] == [
        "start",
        "query",
        "pin",
        "unpin",
        "pin",
        "note",
        "close",
    ]
    assert NOTE in history[-2]["detail"]
    assert not {"command_line", "raw"} & exported.json()["pins"][0].keys()
    assert "private argument" not in exported.text and source["token"] not in exported.text
    audit = admin.get(API + "audit")
    assert NOTE not in audit.text and REASON not in audit.text
    for action in ["started", "query", "pin", "unpin", "note", "closed", "export"]:
        assert "investigation." + action in audit.text


def test_analysts_only_own_sessions_and_admin_oversight(admin, source):
    with account(admin, "first") as analyst, account(admin, "second") as other:
        data = ok(start(analyst, source, event_id=1))
        url = f"{ROOT}/{data['id']}"
        assert data["owner"] == "first" and data["pins"][0]["id"] == 1
        assert ok(other.get(ROOT))["total"] == 0
        assert other.get(url).status_code == 404
        for path, body in [
            ("export", {}),
            ("close", {}),
            ("notes", {"body": NOTE}),
            ("query", QUERY),
        ]:
            assert other.post(f"{url}/{path}", json=body).status_code == 404
        assert ok(admin.get(ROOT))["total"] == 1
        assert ok(admin.get(url))["pin_count"] == 1
        ok(admin.post(url + "/export", json={}))
        for path, body in [("query", QUERY), ("notes", {"body": NOTE}), ("pins", PIN)]:
            assert admin.post(f"{url}/{path}", json=body).status_code == 403
        ok(analyst.post(url + "/query", json=QUERY))
        ok(admin.post(url + "/close", json={}))
        assert ok(analyst.get(url))["history"][-1]["actor"] == "owner"
        assert analyst.post(url + "/query", json=QUERY).status_code == 409


def test_console_roles_only(admin, source):
    url = f"{ROOT}/{ok(start(admin, source))['id']}"
    with closing(browser()) as anonymous:
        assert anonymous.get(ROOT).status_code == 401
    for role in ["engineer", "viewer"]:
        with account(admin, role, role) as client:
            assert client.get(ROOT).status_code == 403
            assert start(client, source).status_code == 403
            assert client.post(url + "/export", json={}).status_code == 403
    key = ok(
        admin.post(API + "keys", json={"name": "Read", "scopes": ["alerts", "events", "audit"]})
    )
    assert admin.get(ROOT, headers=bearer(key)).status_code == 403
    assert admin.post(url + "/query", headers=bearer(key), json=QUERY).status_code == 403


def test_foreign_pin_is_rejected_atomically(admin, source):
    other = enroll(admin, hostname="other.example")
    ok(send(admin, other, event(host="other.example")))
    assert start(admin, source, event_id=2).status_code == 404
    assert start(admin, {"id": 99}).status_code == 404
    assert ok(admin.get(ROOT))["total"] == 0
    data = ok(start(admin, source))
    url = f"{ROOT}/{data['id']}"
    for eid in [2, 99]:
        assert admin.post(url + "/pins", json={**PIN, "event_id": eid}).status_code == 404
    assert ok(admin.get(url))["history"] == data["history"]
    assert [r["id"] for r in ok(admin.post(url + "/query", json=QUERY))["items"]] == [1]


def test_fixed_views_receipt_window_and_result_limit(admin):
    host = enroll(admin, mode="raw")
    old = core.now(3)
    ok(
        send(
            admin,
            host,
            *[
                event(i, meta={}, category=k, timestamp=old)
                for i, k in enumerate(["process", "file", "registry", "net"])
            ],
        )
    )
    with closing(core.connect(app.state.path)) as db, db:
        db.execute("update events set received=? where id=2", (old,))
    url = f"{ROOT}/{ok(start(admin, host))['id']}/query"

    def search(view, **params):
        return ok(admin.post(url, json={"view": view, **params}))

    for view, eid in [("process", 1), ("registry", 3), ("network", 4)]:
        assert [r["id"] for r in search(view, minutes=15)["items"]] == [eid]
    assert not search("file")["items"]
    assert len(search("file", minutes=10080)["items"]) == 1
    assert len(search("recent", process="NOTEPAD.exe")["items"]) == 3
    assert not search("recent", process="notepad%")["items"]
    ok(send(admin, host, *[event(i) for i in range(51)]))
    latest = search("alerts")
    assert latest["more"] and [r["id"] for r in latest["items"]] == list(range(55, 5, -1))


def test_validation_and_active_limit(admin, source):
    for params in [{"reason": "   "}, {"reason": "x" * 241}, {"minutes": 45}, {"owner_id": 2}]:
        assert start(admin, source, **params).status_code == 422
    assert admin.get(ROOT + "?limit=101").status_code == 422
    ids = [ok(start(admin, source))["id"] for _ in range(5)]
    assert start(admin, source).status_code == 409
    page = ok(admin.get(ROOT + "?limit=2&offset=2&state=active"))
    assert page["total"] == 5 and len(page["items"]) == 2
    url = f"{ROOT}/{ids[0]}"
    for body in [
        {"view": "unlisted"},
        {**QUERY, "endpoint_id": 2},
        {**QUERY, "minutes": 5},
        {**QUERY, "process": "x" * 513},
    ]:
        assert admin.post(url + "/query", json=body).status_code == 422
    for body in ["  ", "n" * 2001]:
        assert admin.post(url + "/notes", json={"body": body}).status_code == 422
    ok(admin.post(url + "/close", json={}))
    ok(start(admin, source))
    assert ok(admin.get(ROOT + "?state=closed"))["total"] == 1


def test_expiry_and_retention_do_not_extend_evidence_lifetime(admin, source):
    data = ok(start(admin, source, event_id=1))
    url = f"{ROOT}/{data['id']}"
    with closing(core.connect(app.state.path)) as db, db:
        db.execute("update investigations set started=?,expires=?", (core.now(2), core.now(1)))
        db.execute("update events set received=?", (core.now(91),))
    core.prune(app.state)
    assert ok(admin.get(ROOT + "?state=expired"))["total"] == 1
    assert ok(admin.get(ROOT + "?state=active"))["total"] == 0
    assert admin.post(url + "/query", json=QUERY).status_code == 409
    assert admin.post(url + "/notes", json={"body": NOTE}).status_code == 409
    expired = ok(admin.post(url + "/export", json={}))
    assert expired["state"] == "expired" and expired["pins"] == [] and not expired["pin_count"]
    with closing(core.connect(app.state.path)) as db, db:
        db.execute("update investigations set started=?,expires=?", (core.now(92), core.now(91)))
    core.prune(app.state)
    assert admin.get(url).status_code == 404
    with closing(core.connect(app.state.path)) as db:
        assert db.execute("select count(*) from investigation_entries").fetchone()[0] == 0
        assert db.execute("pragma foreign_key_check").fetchone() is None


def test_pin_and_transcript_limits_roll_back_mutations(admin, source):
    ok(send(admin, source, *[event(i) for i in range(2, 52)]))
    iid = ok(start(admin, source))["id"]
    url = f"{ROOT}/{iid}"
    with closing(core.connect(app.state.path)) as db, db:
        db.execute(
            """insert into investigation_pins(investigation_id,event_id,pinned_at)
               select ?,id,? from events where id<=50""",
            (iid, core.now()),
        )
    assert admin.post(url + "/pins", json={**PIN, "event_id": 51}).status_code == 409
    assert ok(admin.get(url))["pin_count"] == 50
    with closing(core.connect(app.state.path)) as db, db:
        db.executemany(
            """insert into investigation_entries(investigation_id,timestamp,actor,action,detail)
               values(?,?,'owner','note','test')""",
            [(iid, core.now())] * 200,
        )
    assert admin.post(url + "/pins", json={**PIN, "pinned": False}).status_code == 409
    assert admin.post(url + "/notes", json={"body": NOTE}).status_code == 409
    closed = ok(admin.post(url + "/close", json={}))
    assert closed["pin_count"] == 50 and closed["state"] == "closed"
