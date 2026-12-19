import io
import zipfile
from contextlib import closing

import pytest
import yaml
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from server import core, rules

SOURCE = """name: Local Notepad test
id: b1d80949-0b0c-4297-aef1-5ee6f7df379a
version: 1.0.0
condition: evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
min-engine-version: 3.1.1
labels:
  severity: low
"""


@pytest.fixture
def client(tmp_path):
    app = FastAPI()
    app.include_router(rules.router)
    app.state.path = tmp_path / "case.db"
    app.state.demo = False
    app.state.limiter = core.Limiter()
    with closing(core.connect(app.state.path)) as conn, conn:
        core.migrate(conn)
        for role in ("engineer", "viewer"):
            uid = conn.execute(
                "INSERT INTO users(username, password, role) VALUES(?, '!', ?)", (role, role)
            ).lastrowid
            conn.execute(
                "INSERT INTO sessions VALUES(?,?,?)", (core.digest(role), uid, core.now(-1))
            )
        conn.execute(
            """INSERT INTO keys(name,hash,scopes) VALUES('poll',?, '["policies"]')""",
            (core.digest("poll"),),
        )
    with TestClient(app) as client:
        client.cookies.set("panoptic", "engineer")
        yield client


@pytest.mark.parametrize(
    "suffix",
    [
        "action: []",
        "enabled: 'false'",
        "name: Duplicate",
        "tags: [yes]",
        "references: [1]",
        "tags: &a [*a]",
        "notes: '{{ . }}'",
        r'notes: "\u007b\u007b . }}"',
        "notes: !!str explicit",
        "other: unknown",
        "severity: unknown",
        "---\nname: more",
    ],
)
def test_unsafe_or_ambiguous_rules_are_rejected(suffix):
    with pytest.raises(HTTPException) as error:
        rules.validate_rule(SOURCE + suffix)
    assert error.value.status_code == 422


def test_role_and_scope_boundaries(client):
    client.cookies.set("panoptic", "viewer")
    assert client.post("/rules", json={"source": SOURCE}).status_code == 403
    assert client.post("/policies", json={"name": "Test"}).status_code == 403
    assert client.get("/rules").status_code == 200
    client.headers["Authorization"] = "Bearer poll"
    assert client.get("/policies").status_code == 200
    assert client.get("/rules").status_code == 403
    assert client.get("/coverage").status_code == 403
    assert client.get("/policies/1/export").status_code == 403
    assert client.post("/policies", json={"name": "Test"}).status_code == 403


def test_publication_pins_cas_and_rollback(client):
    payload = {"source": SOURCE}
    assert client.post("/rules/validate", json=payload).status_code == 200
    assert client.post("/rules", json=payload).json() == {"id": 1, "version": 1}
    assert client.post("/rules", json=payload).status_code == 409
    policy = {"name": "Test", "rules": {"1": 1}, "publish": True}
    assert client.post("/policies", json=policy).status_code == 422
    payload.update(base_version=1, publish=True)
    assert client.put("/rules/1", json=payload).json()["version"] == 2
    assert client.put("/rules/1", json=payload).status_code == 409
    policy["rules"]["1"] = 2
    assert client.post("/policies", json=policy).json()["version"] == 1
    payload.update(base_version=2, source=SOURCE + "severity: high")
    assert client.put("/rules/1", json=payload).json()["version"] == 3
    policy.update(base_version=1, publish=False, rules={"1": 3})
    assert client.put("/policies/1", json=policy).json()["version"] == 2
    listed = client.get("/policies").json()["items"][0]
    assert listed["approved"] == {"1": 2} and listed["rules"] == {"1": 3}
    with zipfile.ZipFile(io.BytesIO(client.get("/policies/1/export").content)) as archive:
        expected = yaml.safe_load(SOURCE)
        assert archive.namelist() == [expected["id"] + ".yml"]
        assert rules.validate_rule(archive.read(archive.namelist()[0]).decode()) == expected
    old = client.get("/rules/1?version=2").json()
    assert len(old["history"]) == 3
    payload.update(base_version=3, source=old["source"])
    assert client.put("/rules/1", json=payload).json()["version"] == 4
    assert client.get("/rules/1").json()["document"] == expected
    assert client.get("/rules/1?version=3").json()["document"]["severity"] == "high"


def test_coverage_scope_and_observations(client):
    with closing(core.connect(client.app.state.path)) as conn, conn:
        rid = rules.seed_rule(
            conn, "Test", "low", "Execution", "T1059.001", "evt.name = 'CreateProcess'"
        )
        pid = rules.seed_policy(conn, "Test", [rid])
        conn.execute("INSERT INTO groups(name,policy_id) VALUES('Sample',?)", (pid,))
        conn.execute("INSERT INTO endpoints(hostname,group_id) VALUES('EXAMPLE',1)")
        conn.execute(
            """INSERT INTO events(endpoint_id,timestamp,received,category,name,raw,technique)
         VALUES(1,?,?,'alert','Example','{}','T1059.001')""",
            (core.now(), core.now()),
        )
    data = client.get("/coverage?group_id=1&policy_id=1").json()
    assert data["assigned"][0]["technique"] == "T1059.001"
    assert data["observed"] == {"T1059.001": 1}
    assert data["techniques"]["T1059.001"] == ["PowerShell", ["TA0002"]]
    assert client.get("/coverage?group_id=2").json()["observed"] == {}
    assert client.get("/coverage?policy_id=2").json()["assigned"] == []
