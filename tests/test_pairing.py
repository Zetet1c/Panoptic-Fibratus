"""Interactive Windows setup across the admin and sensor trust boundary."""

import secrets
from contextlib import closing

import pytest
from test_api import API, HOST, bearer, browser, event
from test_api import admin as admin
from test_api import isolated as isolated
from test_enrollment import CONFIGURED, STATUS, device, listing, ok, register

from server import core
from server.main import app

PAIR = API + "sensor/pair"
QUEUE = API + "pairings"
PAYLOAD = {"hostname": HOST, "version": "3.1.1"}


def proof():
    return {"token": "pa_" + secrets.token_urlsafe(32)}


def poll(sensor, key, hostname=HOST):
    return sensor.post(PAIR, json={**PAYLOAD, "hostname": hostname}, headers=bearer(key))


def test_approve_one_host_and_observe_quiet_sensor(admin):
    grant = proof()
    gid = ok(admin.post(API + "groups", json={"name": "Test lab"}))["id"]
    with closing(browser()) as sensor:
        assert sensor.get(QUEUE).status_code == 401
        assert sensor.post(PAIR, json=PAYLOAD).status_code == 401
        first = ok(poll(sensor, grant))
        code = first["code"]
        assert not first["approved"] and len(code) == 8 and code.isdigit()
        assert ok(poll(sensor, grant)) == first
        assert poll(sensor, grant, "different").status_code == 410
        response = admin.get(QUEUE)
        row = ok(response)["items"][0]
        assert row["state"] == "pending" and not row["endpoint_id"] and row["hostname"] == HOST
        assert "code" not in row and "proof_hash" not in row
        url = f"{QUEUE}/{row['id']}/approve"
        assert sensor.post(url, json={"code": code}).status_code == 401
        assert register(sensor, grant, device()).status_code == 401
        wrong = f"{(int(code) + 1) % 100000000:08d}"
        assert admin.post(url, json={"code": wrong}).status_code == 422
        assert admin.post(url, json={"code": code, "group_id": 999}).status_code == 422
        assert not listing(admin)
        ok(admin.post(url, json={"code": code, "group_id": gid}))
        assert admin.post(url, json={"code": code}).status_code == 409
        assert ok(poll(sensor, grant)) == {**first, "approved": True}
        assert ok(admin.get(QUEUE))["items"][0]["state"] == "approved"
        assert register(sensor, grant, device(hostname="other")).status_code == 401
        host = device()
        reply = ok(register(sensor, grant, host))
        assert register(sensor, grant, device()).status_code == 401
        assert poll(sensor, proof()).status_code == 409
        assert listing(admin)[0]["group_name"] == "Test lab"
        assert ok(admin.get(QUEUE))["items"][0]["state"] == "registered"
        auth = ("panoptic", host["credential"])
        ok(sensor.post(STATUS, auth=auth, json=CONFIGURED))
        ok(
            sensor.post(
                API + "sensor/check-in",
                auth=auth,
                json={**PAYLOAD, "service": "running", "managed": True, "observed": {}},
            )
        )
        row = ok(admin.get(QUEUE))["items"][0]
        assert row["state"] == "configured" and row["endpoint_id"] == reply["id"]
        assert row["checked"] and row["managed"] and not row["last_seen"]
        ok(sensor.post(API + "ingest", auth=auth, json=[event()]))
        assert ok(admin.get(QUEUE))["items"][0]["last_seen"]
        with closing(core.connect(app.state.path)) as conn:
            assert grant["token"] not in "\n".join(conn.iterdump())
        for url in (QUEUE, API + "audit", API + "enrollment-tokens"):
            body = admin.get(url).text
            assert grant["token"] not in body and core.digest(grant["token"]) not in body


@pytest.mark.parametrize("state", ["denied", "expired", "revoked"])
def test_pairing_disallowed(admin, state):
    key = proof()
    code = ok(poll(admin, key))["code"]
    row = ok(admin.get(QUEUE))["items"][0]
    url = f"{QUEUE}/{row['id']}"
    if state == "denied":
        ok(admin.post(url + "/deny", json={}))
    if state == "revoked":
        ok(admin.post(url + "/approve", json={"code": code}))
        tid = listing(admin)[0]["id"]
        ok(admin.post(API + f"enrollment-tokens/{tid}/revoke", json={}))
    if state == "expired":
        with closing(core.connect(app.state.path)) as conn, conn:
            conn.execute("update pairings set expires=?", (core.now(1),))
    assert ok(admin.get(QUEUE))["items"][0]["state"] == state
    assert poll(admin, key).status_code == 410
    assert admin.post(url + "/approve", json={"code": code}).status_code == 409
    assert register(admin, key, device()).status_code == 401


def test_new_requests_are_bounded_separately_from_polling(admin):
    first = proof()
    ok(poll(admin, first))
    for _ in range(29):
        ok(poll(admin, proof()))
    assert poll(admin, proof()).status_code == 429
    assert poll(admin, first).is_success
