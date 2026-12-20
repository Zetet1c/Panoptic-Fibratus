"""One-time enrollment through the real API and a fresh on-disk SQLite database."""

import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest
from test_api import API, HOST, ORIGIN, bearer, browser, credentials, enroll, event, send, setup
from test_api import admin as admin
from test_api import isolated as isolated
from test_rules import SOURCE

from server import core
from server.main import app

TOKENS = API + "enrollment-tokens"
ENROLL = API + "sensor/enroll"
STATUS = API + "sensor/enrollment-status"
REQUEST = {"name": "Workstations"}
CONFIGURED = {"hostname": HOST, "status": "configured", "error": ""}


def ok(response):
    assert response.is_success, response.status_code
    return response.json()


def issue(client, **options):
    return ok(client.post(TOKENS, json={**REQUEST, **options}))


def listing(client):
    return ok(client.get(TOKENS))["items"]


def device(**options):
    return {
        "hostname": HOST,
        "credential": "ps_" + secrets.token_urlsafe(32),
        "version": "3.1.1",
        **options,
    }


def register(client, invitation, payload):
    return client.post(ENROLL, json=payload, headers=bearer(invitation))


def revoke_url(invitation):
    return f"{TOKENS}/{invitation['invite']['id']}/revoke"


def test_enrollment_secret_separation_and_first_telemetry(admin):
    settings = ok(admin.get(TOKENS))
    assert settings["ready"] and settings["origin"] == ORIGIN
    assert settings["version"] == "3.1.1"
    assert settings["installer_url"].startswith("https://github.com/arhodges20/Panoptic-Fibratus/")
    ticket = issue(admin)
    assert re.fullmatch(r"pe_[A-Za-z0-9_-]{43}", ticket["token"])
    invite = ticket["invite"]
    assert invite["state"] == "active" and invite["max_uses"] == 1 and not invite["uses"]
    host = device()
    password = host["credential"]
    with closing(browser()) as sensor:
        reply = register(sensor, ticket, host)
        result = ok(reply)
        assert result["hostname"] == HOST and result["version"] == "3.1.1"
        assert result["policy_id"] == result["policy_version"] == 0 and result["rules"] == []
        assert "no-store" in reply.headers["cache-control"]
        row = listing(admin)[0]
        assert row["state"] == "exhausted" and row["uses"] == 1
        assert row["devices"][0]["endpoint_id"] == result["id"]
        assert row["devices"][0]["status"] == "registered"
        assert ok(sensor.post(STATUS, auth=("panoptic", password), json=CONFIGURED))["ok"]
        reported = listing(admin)[0]["devices"][0]
        assert reported["status"] == "configured" and reported["reported"]
        assert not reported["last_seen"]
        assert send(sensor, ticket, event()).status_code == 401
        assert (
            ok(sensor.post(API + "ingest", auth=("panoptic", password), json=[event()]))["accepted"]
            == 1
        )
        assert listing(admin)[0]["devices"][0]["last_seen"]
    with closing(core.connect(app.state.path)) as db:
        assert db.execute("select token_hash from enrollment_tokens").fetchone()[0] == core.digest(
            ticket["token"]
        )
        assert db.execute("select token_hash from endpoints").fetchone()[0] == core.digest(password)
        stored = "\n".join(db.iterdump())
    audits = admin.get(API + "audit")
    assert ok(audits)["items"]
    for secret in [ticket["token"], password]:
        assert secret not in stored
        for output in [
            reply.text,
            admin.get(TOKENS).text,
            audits.text,
            admin.get(API + "endpoints").text,
        ]:
            assert secret not in output and core.digest(secret) not in output


def test_revocation_keeps_devices_and_their_bound_status(admin):
    ticket = issue(admin, max_uses=3)
    first, second = device(), device(hostname="other.example.test")
    ok(register(admin, ticket, first))
    ok(register(admin, ticket, second))
    revoked = ok(admin.post(revoke_url(ticket), json={}))
    assert revoked["state"] == "revoked" and revoked["uses"] == 2 and revoked["revoked"]
    assert register(admin, ticket, device(hostname="new.test")).status_code == 401
    auth = ("panoptic", first["credential"])
    assert admin.post(STATUS, json=CONFIGURED, headers=bearer(ticket)).status_code == 401
    assert (
        admin.post(STATUS, json=CONFIGURED, auth=("panoptic", second["credential"])).status_code
        == 403
    )
    bad = {**CONFIGURED, "error": "validate"}
    assert admin.post(STATUS, json=bad, auth=auth).status_code == 422
    assert (
        admin.post(
            STATUS, json={**bad, "status": "failed", "error": "raw details"}, auth=auth
        ).status_code
        == 422
    )
    ok(admin.post(STATUS, json={**bad, "status": "failed"}, auth=auth))
    devices = {d["hostname"]: d for d in listing(admin)[0]["devices"]}
    assert devices[HOST]["status"] == "failed" and devices[HOST]["error"] == "validate"
    assert devices[second["hostname"]]["status"] == "registered"
    assert (
        ok(send(admin, {"token": second["credential"]}, event(host=second["hostname"])))["accepted"]
        == 1
    )


def test_duplicate_hostname_and_credential_do_not_consume_uses(admin):
    existing = enroll(admin)
    ticket = issue(admin)
    assert register(admin, ticket, device(hostname=HOST.lower())).status_code == 409
    duplicate = device(hostname="new.example.test", credential=existing["token"])
    assert register(admin, ticket, duplicate).status_code == 409
    assert listing(admin)[0]["uses"] == 0
    assert ok(send(admin, existing, event()))["accepted"] == 1
    ok(register(admin, ticket, device(hostname="new.example.test")))
    assert register(admin, ticket, device(hostname="another.example.test")).status_code == 401
    assert ok(admin.get(API + "endpoints"))["total"] == 2


def test_concurrent_redemptions_cannot_overrun_last_slot(admin):
    ticket = issue(admin)
    ready = Barrier(2, timeout=10)

    def redeem(name):
        # Independent clients share the admin fixture's application lifespan.
        with closing(browser()) as sensor:
            ready.wait()
            return register(sensor, ticket, device(hostname=name)).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        codes = sorted(executor.map(redeem, ["a.example.test", "b.example.test"]))
    assert codes == [200, 401]
    row = listing(admin)[0]
    assert row["uses"] == len(row["devices"]) == ok(admin.get(API + "endpoints"))["total"] == 1


def test_expiry_and_validation(admin):
    for bad in [
        {"hours": 0},
        {"hours": 169},
        {"max_uses": 0},
        {"max_uses": 501},
        {"name": "  "},
        {"group_id": 88},
        {"policy_id": 99},
        {"origin": "https://other.test"},
    ]:
        assert admin.post(TOKENS, json={**REQUEST, **bad}).status_code == 422
    assert not listing(admin)
    ticket = issue(admin, hours=1)
    for bad in [
        {"version": "0.0.0"},
        {"hostname": "a b"},
        {"credential": "short"},
        {"policy_id": 1},
    ]:
        assert register(admin, ticket, device(**bad)).status_code == 422
    assert admin.post(ENROLL, json=device()).status_code == 401
    with closing(core.connect(app.state.path)) as db, db:
        db.execute("update enrollment_tokens set expires=?", (core.now(1),))
    assert listing(admin)[0]["state"] == "expired"
    assert register(admin, ticket, device()).status_code == 401
    assert not listing(admin)[0]["uses"] and not ok(admin.get(API + "endpoints"))["items"]


def test_group_policy_is_frozen_at_issue_and_incompatible_rules_block_new_invites(admin):
    rule = ok(admin.post(API + "rules", json={"source": SOURCE, "publish": True}))
    policy = {"name": "Editor", "rules": {str(rule["id"]): 1}, "publish": True}
    pid = ok(admin.post(API + "policies", json=policy))["id"]
    gid = ok(admin.post(API + "groups", json={"name": "Lab", "policy_id": pid}))["id"]
    ticket = issue(admin, group_id=gid)
    assert ticket["invite"]["policy_id"] == pid and ticket["invite"]["policy_version"] == 1
    update = {
        "base_version": 1,
        "source": SOURCE.replace("CreateProcess", "CreateFile"),
        "publish": True,
    }
    ok(admin.put(API + f"rules/{rule['id']}", json=update))
    ok(
        admin.put(
            API + f"policies/{pid}",
            json={**policy, "rules": {str(rule["id"]): 2}, "base_version": 1},
        )
    )
    assert admin.post(TOKENS, json={"name": "Incompatible", "policy_id": pid}).status_code == 422
    ok(admin.patch(API + f"groups/{gid}", json={"name": "Lab", "policy_id": None}))
    data = ok(register(admin, ticket, device()))
    assert data["policy_id"] == pid and data["policy_version"] == 1
    assert len(data["rules"]) == 1 and "CreateProcess" in data["rules"][0]["condition"]
    assert set(data["rules"][0]) == {"id", "name", "condition", "severity", "tactic", "technique"}
    host = ok(admin.get(API + f"endpoints/{data['id']}"))
    assert host["policy_id"] == pid and host["group_id"] == gid and host["mode"] == "detections"


@pytest.mark.parametrize("role", ["engineer", "viewer", "analyst"])
def test_only_admin_can_manage_invitations(admin, role):
    ticket = issue(admin)
    account = credentials("operator")
    ok(admin.post(API + "users", json={**account, "role": role}))
    with closing(browser()) as other:
        assert other.get(TOKENS).status_code == 401
        ok(other.post(API + "login", json=account))
        assert other.get(TOKENS).status_code == 403
        assert other.post(TOKENS, json=REQUEST).status_code == 403
        assert other.post(revoke_url(ticket), json={}).status_code == 403
    key = ok(admin.post(API + "keys", json={"name": "Export", "scopes": ["endpoints", "audit"]}))
    assert admin.get(TOKENS, headers=bearer(key)).status_code == 403
    assert register(admin, key, device()).status_code == 401
    assert listing(admin)[0]["state"] == "active"


@pytest.mark.parametrize("demo", [True, False])
def test_disabled_in_demo_or_without_https(monkeypatch, demo):
    if demo:
        monkeypatch.setenv("PANOPTIC_DEMO", "1")
    else:
        monkeypatch.setenv("PANOPTIC_ORIGIN", "")
    with browser() as client:
        if not demo:
            setup(client, credentials())
        assert not ok(client.get(TOKENS))["ready"]
        assert not client.post(TOKENS, json=REQUEST).is_success
        assert not register(
            client, {"token": "pe_" + secrets.token_urlsafe(32)}, device()
        ).is_success
        assert not client.post(
            STATUS, json=CONFIGURED, auth=("panoptic", device()["credential"])
        ).is_success


def test_scoped_rules_and_observed_health(admin):
    from server.endpoint_rules import STOCK, signature

    group = ok(admin.post(API + "groups", json={"name": "Engineering"}))["id"]
    host = device()
    eid = ok(register(admin, issue(admin, group_id=group), host))["id"]
    uid = next(k for k, v in STOCK.items() if not v["protected"])
    fixed = next(k for k, v in STOCK.items() if v["protected"])
    rules = API + "endpoint-rules"
    url = API + "sensor/check-in"
    auth = ("panoptic", host["credential"])
    base = dict(hostname=HOST, version="3.1.1", service="running", managed=True, observed={})
    assert admin.post(url, json=base).status_code == 401
    assert admin.post(url, json=dict(base, hostname="other"), auth=auth).status_code == 403
    assert not ok(admin.post(url, json=dict(base, managed=False), auth=auth))["apply"]
    assert len(ok(admin.get(rules))["items"]) == 134
    assert sum(v["protected"] for v in STOCK.values()) == 50
    choice = dict(scope="group", target=group, uid=uid, enabled=False)
    assert admin.post(rules, json=dict(choice, uid=fixed)).status_code == 422
    ok(admin.post(rules, json=choice))

    def check(**args):
        return ok(admin.post(url, json=dict(base, **args), auth=auth))

    assert check()["disabled"] == [uid]
    change = dict(choice, scope="host", target=eid, enabled=True)
    ok(admin.post(rules, json=change))
    assert check()["disabled"] == []
    ok(admin.post(rules, json=dict(change, enabled=None)))
    assert check()["disabled"] == [uid]
    ok(admin.post(API + "rules", json=dict(source=SOURCE, publish=True)))
    custom = next(i for i in ok(admin.get(rules))["items"] if i["source"] == "Custom")
    pin = dict(choice, uid=custom["uid"], enabled=True, revision=1)
    assert admin.post(rules, json=dict(pin, revision=2)).status_code == 409
    ok(admin.post(rules, json=pin))
    record = check()["rules"][0]
    assert record["id"] == custom["uid"]
    inventory = {rid: "a" * 64 for rid in STOCK if rid != uid}
    inventory[record["id"]] = signature(record)
    check(observed=inventory)
    result = ok(admin.get(rules, params={"scope": "group", "target": group}))
    assert result["sensors"][0]["pending"] == 0
    assert ok(admin.get(API + "endpoints"))["items"][0]["health"] == "Running"
    assert not check(service="stopped", error="service", observed=None)["apply"]
    assert ok(admin.get(API + "endpoints"))["items"][0]["health"] == "Degraded"
    assert not ok(admin.get(rules, params={"target": eid}))["sensors"][0]["known"]


def test_existing_host_upgrade_and_rotation(admin):
    sensor = enroll(admin)
    url = API + "sensor/check-in"
    body = dict(hostname=HOST, version="3.1.1", service="running", managed=True, observed={})
    auth = ("panoptic", sensor["token"])
    assert ok(admin.post(url, json=body, auth=auth))["apply"]
    status = ok(admin.get(API + "endpoints/1"))
    assert status["checked"] and status["managed"]
    ok(admin.post(API + "endpoints/1/rotate", json={"origin": ORIGIN}))
    assert not ok(admin.get(API + "endpoints/1"))["checked"]
    assert admin.post(url, json=body, auth=auth).status_code == 401
    raw = enroll(admin, mode="raw", hostname="other")
    assert (
        admin.post(
            url, json=dict(body, hostname="other"), auth=("panoptic", raw["token"])
        ).status_code
        == 401
    )


def test_rule_permissions_and_mixed_telemetry(admin):
    detection = enroll(admin)
    raw = enroll(admin, mode="raw", hostname="raw.example")
    ok(send(admin, detection, event()))
    ok(send(admin, raw, event(host="raw.example", meta={})))
    assert {e["category"] for e in ok(admin.get(API + "telemetry"))["items"]} == {
        "alert",
        "process",
    }
    assert ok(admin.get(API + "telemetry?endpoint_id=1"))["total"] == 1
    account = credentials("analyst")
    ok(admin.post(API + "users", json=dict(account, role="analyst")))
    analyst = browser()
    ok(analyst.post(API + "login", json=account))
    rules = API + "endpoint-rules"
    uid = ok(analyst.get(rules))["items"][0]["uid"]
    assert (
        analyst.post(rules, json=dict(scope="host", target=1, uid=uid, enabled=False)).status_code
        == 403
    )


def test_preflight_and_command_do_not_consume_or_expose_grant(admin):
    from server.enrollment import INSTALLER_HASH, windows_command

    invite = issue(admin)
    settings = ok(admin.get(TOKENS))
    for key in ["command", "adopt_command"]:
        script = settings[key]
        assert invite["token"] not in script and ORIGIN in script and INSTALLER_HASH in script
        assert "Get-FileHash" in script and ("-adopt" in script) == (key == "adopt_command")
    assert not windows_command("https://evil.example'; Write-Output 1")
    url = API + "sensor/preflight"
    body = {"hostname": HOST}
    assert admin.post(url, json=body).status_code == 401
    for _ in range(2):
        assert ok(admin.post(url, json=body, headers=bearer(invite)))["ok"]
    assert listing(admin)[0]["uses"] == 0
    ok(register(admin, invite, device()))
    assert admin.post(url, json=body, headers=bearer(invite)).status_code == 401
