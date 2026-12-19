"""The live view is backed only by retained records and console roles."""

from contextlib import closing

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from server import core, live


@pytest.fixture
def browser(tmp_path, monkeypatch):
    monkeypatch.setenv("PANOPTIC_KIBANA_URL", "https://security.example.org:5601/app/security")
    monkeypatch.delenv("PANOPTIC_DEFENDER_URL", raising=False)
    app = FastAPI()
    app.include_router(live.router)
    app.state.path = tmp_path / "records.db"
    app.state.demo = False
    with closing(core.connect(app.state.path)) as db, db:
        core.migrate(db)
        for name in ("admin", "viewer", "analyst"):
            uid = db.execute(
                "INSERT INTO users(username,password,role) VALUES(?,'!',?)", (name, name)
            ).lastrowid
            db.execute("INSERT INTO sessions VALUES(?,?,?)", (core.digest(name), uid, core.now(-1)))
        db.execute(
            """INSERT INTO keys(name,hash,scopes) VALUES('collector',?,'["alerts","events"]')""",
            (core.digest("collector"),),
        )
        db.executemany(
            "INSERT INTO endpoints(hostname,mode) VALUES(?,?)", [("A", "raw"), ("B", "detections")]
        )
        for kind in ("alert", "process", "file", "alert"):
            add(db, kind)
    with TestClient(app) as client:
        client.cookies.set("panoptic", "viewer")
        yield client


def add(db, kind, days=0):
    return db.execute(
        """INSERT INTO events(endpoint_id,category,name,timestamp,received,process,pid,
        username,command_line,raw) VALUES(?,?,'Sample',?,?,'Notepad.exe',537,'account','sensitive','{}')""",
        (2 if kind == "alert" else 1, kind, core.now(days), core.now()),
    ).lastrowid


def test_live_sequence_order_and_no_scope_escalation(browser):
    initial = browser.get("/live?limit=2").json()
    assert [r["id"] for r in initial["items"]] == [3, 4]
    assert initial["next_cursor"] == 4 and not initial["more"]
    assert not initial["destinations"]
    assert "raw" not in initial["items"][0] and "command_line" not in initial["items"][0]
    assert browser.get("/live?cursor=4").json()["items"] == []
    assert browser.get("/live?cursor=-1").status_code == 422
    assert browser.get("/live?limit=101").status_code == 422
    assert browser.get("/live?endpoint_id=3").status_code == 404
    assert browser.get("/live", headers={"Authorization": "Bearer collector"}).status_code == 403
    browser.cookies.clear()
    assert browser.get("/live").status_code == 401


def test_filtered_cursor_catches_late_receipts_and_skips_nonmatches(browser):
    with closing(core.connect(browser.app.state.path)) as db, db:
        add(db, "file")
        add(db, "alert", days=3)
        add(db, "alert")
    base = "/live?endpoint_id=2&category=alert&process=notepad.exe&limit=1&cursor="
    page = browser.get(base + "4").json()
    assert page["source"]["hostname"] == "B"
    assert page["next_cursor"] == 6 and page["more"]
    assert page["items"][0]["id"] == 6
    page = browser.get(base + "6").json()
    assert page["items"][0]["id"] == 7 and not page["more"]
    assert browser.get("/live?cursor=4&process=unknown").json()["next_cursor"] == 7
    assert browser.get("/live?process=%25").json()["items"] == []


def test_bounded_scans_and_restore(browser, monkeypatch):
    monkeypatch.setattr(live, "SCAN", 2)
    page = browser.get("/live?cursor=0&category=file").json()
    assert page["items"] == [] and page["next_cursor"] == 2 and page["more"]
    page = browser.get("/live?cursor=2&category=file").json()
    assert page["items"][0]["id"] == 3 and not page["more"]
    assert browser.get("/live?cursor=100").json()["reset"]
    with closing(core.connect(browser.app.state.path)) as db, db:
        db.execute("delete from events")
    assert browser.get("/live?cursor=4").json()["next_cursor"] == 4


def test_review_handoff_is_audited_minimal_and_manual(browser):
    payload = {"event_id": 2, "product": "Kibana"}
    assert browser.post("/live/handoff", json=payload).status_code == 403
    browser.cookies.set("panoptic", "analyst")
    assert browser.get("/live").json()["destinations"] == ["Kibana"]
    assert browser.post("/live/handoff", json={**payload, "event_id": 10}).status_code == 404
    assert (
        browser.post("/live/handoff", json={**payload, "url": "https://example.org"}).status_code
        == 422
    )
    result = browser.post("/live/handoff", json=payload).json()
    assert result["url"] == "https://security.example.org:5601/app/security"
    assert result["hostname"] == "A" and result["pid"] == 537
    assert not (set(result) & {"username", "command_line", "raw", "name"})
    with closing(core.connect(browser.app.state.path)) as db:
        assert db.execute("select username,action from audit").fetchone()[:] == (
            "analyst",
            "handoff.prepared",
        )
    browser.app.state.demo = True
    assert browser.post("/live/handoff", json=payload).status_code == 404
    assert browser.get("/live").json()["destinations"] == []


@pytest.mark.parametrize(
    "url",
    [
        "https://user@security.example/",
        "https://example.org?token=example",
        "http://example.org",
        "https://example.org:99999",
        "https://evil.example/#anything",
        "https://example.org/../path",
        "https://example.org/%2e",
        "https://example.org/\\invalid",
        "javascript:alert(0)",
    ],
)
def test_review_destination_restrictions(browser, monkeypatch, url):
    monkeypatch.setenv("PANOPTIC_KIBANA_URL", url)
    browser.cookies.set("panoptic", "admin")
    assert browser.get("/live").json()["destinations"] == []
    assert (
        browser.post("/live/handoff", json={"event_id": 1, "product": "Kibana"}).status_code == 404
    )
