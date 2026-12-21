"""Endpoint timelines derive only from host-bound, server-recorded evidence."""

from contextlib import closing

from test_api import API, HOST, ORIGIN, bearer, browser, credentials, enroll, event, send
from test_api import admin as admin
from test_api import isolated as isolated
from test_enrollment import CONFIGURED, STATUS, device, issue, ok, register
from test_rules import SOURCE

from server import core
from server.endpoint_rules import STOCK
from server.main import app

ENDPOINTS = API + "endpoints"


def timeline(client, eid):
    return ok(client.get(f"{ENDPOINTS}/{eid}/history"))["items"]


def test_receipts_and_setup_use_server_times_and_exclude_other_devices(admin):
    invitation = issue(admin)
    host = device()
    eid = ok(register(admin, invitation, host))["id"]
    auth = ("panoptic", host["credential"])
    ok(admin.post(STATUS, auth=auth, json=CONFIGURED))
    check = dict(hostname=HOST, version="3.1.1", service="running", managed=True, observed={})
    ok(admin.post(API + "sensor/check-in", auth=auth, json=check))
    ok(admin.post(API + "sensor/check-in", auth=auth, json=dict(check, service="stopped")))
    other = enroll(admin, hostname="other")
    assert send(admin, other, event()).status_code == 403
    token = {"token": host["credential"]}
    assert send(admin, token, event(meta={})).status_code == 422
    # The submitted event time must not become an inventory milestone.
    ok(send(admin, token, event(timestamp=core.now(300))))
    ok(send(admin, token, event(2)))
    detail = ok(admin.get(f"{ENDPOINTS}/{eid}"))
    items = timeline(admin, eid)
    assert [i["kind"] for i in items] == [
        "ingest",
        "ingest",
        "failure",
        "check-in",
        "enrollment",
        "endpoint",
        "enrollment",
    ]
    assert [i["timestamp"] for i in items] == sorted((i["timestamp"] for i in items), reverse=True)
    assert items[0]["timestamp"] == detail["last_seen"] == detail["last_alert"]
    assert items[1]["timestamp"] == detail["first_seen"]
    assert "rule.name" in items[2]["detail"]
    assert items[3]["timestamp"] == detail["checked"] and "stopped" in items[3]["detail"]
    assert items[4]["title"] == "Setup configured"
    for secret in [invitation["token"], host["credential"]]:
        assert secret not in str(items) and core.digest(secret) not in str(items)
    assert [h["id"] for h in ok(admin.get(ENDPOINTS + "?sort=checked"))["items"]] == [
        eid,
        other["id"],
    ]


def test_snapshot_preserves_original_policy_name_while_assignment_follows_group(admin):
    rid = ok(admin.post(API + "rules", json=dict(source=SOURCE, publish=True)))["id"]
    policy = dict(name="Original", rules={str(rid): 1}, publish=True)
    pid = ok(admin.post(API + "policies", json=policy))["id"]
    gid = ok(admin.post(API + "groups", json=dict(name="Lab", policy_id=pid)))["id"]
    eid = ok(register(admin, issue(admin, group_id=gid), device()))["id"]
    ok(admin.put(API + f"policies/{pid}", json=dict(policy, name="Current", base_version=1)))
    ok(admin.patch(ENDPOINTS, json=dict(ids=[eid], policy_id=None)))
    row = ok(admin.get(f"{ENDPOINTS}/{eid}"))
    assert row["policy_id"] is None
    assert row["effective_policy_id"] == row["enrollment_policy_id"] == pid
    assert (row["policy_name"], row["policy_version"]) == ("Current", 2)
    assert (row["enrollment_policy_name"], row["enrollment_policy_version"]) == ("Original", 1)
    ok(admin.patch(ENDPOINTS, json=dict(ids=[eid], group_id=None)))
    row = ok(admin.get(f"{ENDPOINTS}/{eid}"))
    assert row["effective_policy_id"] is row["policy_version"] is None
    assert row["enrollment_policy_name"] == "Original"


def test_audit_scope_roles_and_exact_endpoint_matching(admin):
    gid = ok(admin.post(API + "groups", json={"name": "Lab"}))["id"]
    eid = enroll(admin, group_id=gid)["id"]
    other = enroll(admin, hostname="other")["id"]
    uid = next(key for key, value in STOCK.items() if not value["protected"])
    choice = dict(scope="host", target=eid, uid=uid, enabled=False)
    ok(admin.post(API + "endpoint-rules", json=choice))
    ok(admin.post(API + "endpoint-rules", json=dict(choice, scope="group", target=gid)))
    ok(admin.patch(ENDPOINTS, json=dict(ids=[other, eid], policy_id=None, notes="private note")))
    ok(admin.post(f"{ENDPOINTS}/{eid}/rotate", json={"origin": ORIGIN}))
    ok(admin.post(API + "deployments", json=dict(ids=[eid], enabled=False)))
    with closing(core.connect(app.state.path)) as db, db:
        for action, detail in [
            ("endpoint.rotated", f"{eid}0"),
            ("endpoints.updated", f"policy_id on [{eid}0]"),
            ("endpoints.updated", f"group_id on [{eid}"),
            ("rules.scoped", f"host {eid}0 · {uid} · vNone · True"),
        ]:
            core.audit(db, {"username": "unrelated"}, action, detail)
    items = timeline(admin, eid)
    assert [i["kind"] for i in items] == ["deployment", "endpoint", "policy", "rule", "endpoint"]
    assert STOCK[uid]["name"] in items[3]["detail"]
    assert "private note" not in str(items) and "unrelated" not in str(items)
    assert [i["kind"] for i in timeline(admin, other)] == ["policy", "endpoint"]
    url = f"{ENDPOINTS}/{eid}/history"
    assert admin.get(f"{ENDPOINTS}/999/history").status_code == 404
    key = ok(admin.post(API + "keys", json=dict(name="Export", scopes=["endpoints", "audit"])))
    assert admin.get(url, headers=bearer(key)).status_code == 403
    account = credentials("reader")
    ok(admin.post(API + "users", json=dict(account, role="viewer")))
    with closing(browser()) as viewer:
        assert viewer.get(url).status_code == 401
        ok(viewer.post(API + "login", json=account))
        public = timeline(viewer, eid)
        assert [i["kind"] for i in public] == ["deployment", "endpoint"]
        assert "owner" not in str(public)


def test_history_limited_across_sources_without_writes(admin):
    eid = enroll(admin)["id"]
    with closing(core.connect(app.state.path)) as db:
        for n in range(60):
            stamp = core.now(-n / 86400)
            db.execute("insert into failures values(null,?,?,?)", (eid, stamp, f"Failure {n}"))
            db.execute(
                "insert into deployment_history values(null,?,?,?,?)",
                (eid, stamp, "offered", f"Policy {n}"),
            )
        db.commit()
        version = db.execute("pragma data_version").fetchone()[0]
        items = timeline(admin, eid)
        assert len(items) == 50
        assert {i["detail"] for i in items[:2]} == {"Failure 59", "Policy 59"}
        assert {i["detail"] for i in items[-2:]} == {"Failure 35", "Policy 35"}
        assert timeline(admin, eid) == items
        assert db.execute("pragma data_version").fetchone()[0] == version
