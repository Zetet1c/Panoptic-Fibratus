"""Exercise the native rollout protocol through the production application and SQLite."""

import hashlib
import json
from contextlib import closing

import pytest
from test_api import API, HOST, ORIGIN, bearer, browser, credentials, enroll
from test_api import admin as admin
from test_api import isolated as isolated
from test_rules import SOURCE

DEPLOYMENTS = API + "deployments"
SYNC = API + "sensor/sync"
REPORT = {"hostname": HOST.lower(), "version": "3.1.1"}


def success(reply):
    assert reply.is_success, reply.text
    return reply.json()


def policy(admin, name="Lab", base=0, rule_revision=1, publish=True, policy_id=1):
    body = {"name": name, "rules": {"1": rule_revision}, "publish": publish, "base_version": base}
    if base:
        return success(admin.put(API + f"policies/{policy_id}", json=body))
    return success(admin.post(API + "policies", json=body))


@pytest.fixture
def fleet(admin):
    success(admin.post(API + "rules", json={"source": SOURCE, "publish": True}))
    pid = policy(admin)["id"]
    gid = success(admin.post(API + "groups", json={"name": "Lab group", "policy_id": pid}))["id"]
    return enroll(admin, group_id=gid)


def change(admin, source, **overrides):
    body = {"ids": [source["id"]], "enabled": True, **overrides}
    return admin.post(DEPLOYMENTS, json=body)


def report(admin, source):
    return success(admin.get(f"{DEPLOYMENTS}/{source['id']}"))


def sync(client, source, **values):
    return client.post(SYNC, json={**REPORT, **values}, auth=("panoptic", source["token"]))


def unpack(reply):
    assert hashlib.sha256(reply["bundle"].encode()).hexdigest() == reply["digest"]
    return json.loads(reply["bundle"])


def test_manual_delivery_then_reported_and_cleared(admin, fleet):
    listing = success(admin.get(DEPLOYMENTS))
    assert listing["total"] == 1
    row = listing["items"][0]
    assert row["state"] == "manual" and row["eligible"] and not row["enabled"]
    assert not success(sync(admin, fleet))["bundle"]
    success(change(admin, fleet))
    pending = report(admin, fleet)
    assert pending["state"] == "pending" and pending["desired_version"] == 1
    assert pending["policy_id"] == 1 and pending["rule_count"] == 1
    offer = success(sync(admin, fleet))
    payload = unpack(offer)
    assert payload["hostname"].lower() == HOST.lower()
    assert payload["policy_id"] == 1 and payload["version"] == 1
    assert payload["rules"][0]["name"] == "Local Notepad test"
    assert "action" not in payload["rules"][0]
    assert offer["digest"] == pending["desired_digest"]
    assert report(admin, fleet)["state"] == "pending"  # Response delivery is not proof of loading.
    assert not success(sync(admin, fleet, digest=offer["digest"]))["bundle"]
    current = report(admin, fleet)
    assert current["state"] == "current" and current["heartbeat"]
    assert current["observed_version"] == 1 and current["version"] == "3.1.1"
    assert current["observed_digest"] == offer["digest"] and current["history"]
    success(change(admin, fleet, enabled=False))
    clear = success(sync(admin, fleet, digest=offer["digest"]))
    cleared = unpack(clear)
    assert cleared["policy_id"] == 0 and cleared["version"] == 0 and cleared["rules"] == []
    assert report(admin, fleet)["state"] == "pending"
    success(sync(admin, fleet, digest=clear["digest"]))
    assert report(admin, fleet)["state"] == "cleared"
    assert fleet["token"] not in admin.get(DEPLOYMENTS).text
    assert fleet["token"] not in admin.get(API + "audit").text


def test_only_published_policy_pins_are_delivered(admin, fleet):
    success(change(admin, fleet))
    old = success(sync(admin, fleet))
    success(sync(admin, fleet, digest=old["digest"]))
    edited = SOURCE.replace("notepad.exe", "explorer.exe")
    success(admin.put(API + "rules/1", json={"base_version": 1, "source": edited, "publish": True}))
    policy(admin, base=1, rule_revision=2, publish=False)
    assert not success(sync(admin, fleet, digest=old["digest"]))["bundle"]
    assert change(admin, fleet, pinned_version=2).status_code == 422
    policy(admin, base=2, rule_revision=2)
    update = success(sync(admin, fleet, digest=old["digest"]))
    assert "explorer.exe" in unpack(update)["rules"][0]["condition"]
    assert update["digest"] != old["digest"]
    success(
        sync(admin, fleet, digest=old["digest"], failed_digest=update["digest"], error="compile")
    )
    failed = report(admin, fleet)
    assert failed["state"] == "failed" and failed["observed_version"] == 1
    assert failed["desired_version"] == 3 and set(failed["versions"]) == {1, 3}
    success(sync(admin, fleet, digest=update["digest"]))
    assert report(admin, fleet)["state"] == "current"
    success(change(admin, fleet, pinned_version=1))
    rollback = success(sync(admin, fleet, digest=update["digest"]))
    assert rollback == old
    success(sync(admin, fleet, digest=rollback["digest"]))
    pinned = report(admin, fleet)
    assert pinned["state"] == "current" and pinned["pinned_version"] == 1
    assert pinned["latest_version"] == 3
    success(change(admin, fleet, pinned_version=None))
    assert success(sync(admin, fleet, digest=old["digest"])) == update


def test_incompatible_revision_holds_last_good_and_permits_pin(admin, fleet):
    success(change(admin, fleet))
    old = success(sync(admin, fleet))
    success(sync(admin, fleet, digest=old["digest"]))
    source = SOURCE.replace("CreateProcess", "CreateFile")
    success(admin.put(API + "rules/1", json={"base_version": 1, "source": source, "publish": True}))
    policy(admin, base=1, rule_revision=2)
    blocked = report(admin, fleet)
    assert blocked["state"] == "blocked" and not blocked["eligible"] and blocked["issue"]
    assert not success(sync(admin, fleet, digest=old["digest"]))["bundle"]
    assert change(admin, fleet).status_code == 422
    success(change(admin, fleet, pinned_version=1))
    assert report(admin, fleet)["state"] == "current"


def test_bulk_rollout_is_atomic_and_rejects_raw_and_unassigned(admin, fleet):
    raw = enroll(admin, hostname="raw.example.test", mode="raw", policy_id=1)
    unassigned = enroll(admin, hostname="unassigned.example.test")
    for invalid in (raw, unassigned):
        assert not report(admin, invalid)["eligible"]
        reply = change(admin, fleet, ids=[fleet["id"], invalid["id"]])
        assert reply.status_code == 422
        assert not report(admin, fleet)["enabled"]
    other = enroll(admin, hostname="other.example.test", policy_id=1)
    success(change(admin, fleet, ids=[fleet["id"], other["id"]]))
    assert report(admin, fleet)["enabled"] and report(admin, other)["enabled"]


def test_credential_scope_and_host_binding(admin, fleet):
    success(change(admin, fleet))
    assert admin.post(SYNC, json=REPORT).status_code == 401
    assert sync(admin, fleet, hostname="other.example.test").status_code == 403
    key = success(
        admin.post(API + "keys", json={"name": "Export", "scopes": ["policies", "endpoints"]})
    )
    assert admin.post(SYNC, json=REPORT, headers=bearer(key)).status_code == 401
    assert admin.get(DEPLOYMENTS, headers=bearer(key)).status_code == 403
    assert admin.get(DEPLOYMENTS, headers=bearer(fleet)).status_code == 401
    assert not report(admin, fleet)["heartbeat"]
    with closing(browser()) as sensor:
        offer = success(sync(sensor, fleet))
        success(sync(sensor, fleet, digest=offer["digest"]))
        assert report(admin, fleet)["state"] == "current"
        new = success(admin.post(API + f"endpoints/{fleet['id']}/rotate", json={"origin": ORIGIN}))
        assert sync(sensor, fleet, digest=offer["digest"]).status_code == 401
        assert report(admin, fleet)["state"] != "current"
        assert report(admin, fleet)["heartbeat"] is None
        assert success(sync(sensor, new, digest=offer["digest"]))["digest"] == offer["digest"]
        assert report(admin, fleet)["state"] == "pending"


@pytest.mark.parametrize("role", ["viewer", "analyst", "engineer"])
def test_rollout_changes_require_administrator(admin, fleet, role):
    account = credentials("observer")
    success(admin.post(API + "users", json={**account, "role": role}))
    with closing(browser()) as other:
        assert other.get(DEPLOYMENTS).status_code == 401
        success(other.post(API + "login", json=account))
        assert other.get(DEPLOYMENTS).is_success
        assert change(other, fleet).status_code == 403
    assert report(admin, fleet)["state"] == "manual"


def test_demo_rejects_management_traffic(monkeypatch):
    monkeypatch.setenv("PANOPTIC_DEMO", "1")
    with browser() as demo:
        assert demo.post(SYNC, json=REPORT).status_code == 403
        assert success(demo.get(DEPLOYMENTS))["total"] > 0


def test_heartbeat_age_and_unoffered_digests(admin, fleet, monkeypatch):
    from server import core, deployments

    success(change(admin, fleet))
    target = report(admin, fleet)["desired_digest"]
    # Knowing the desired value before the first offer must not set observed state.
    offer = success(sync(admin, fleet, digest=target))
    assert offer["digest"] == target
    assert not report(admin, fleet)["observed_digest"]
    success(sync(admin, fleet, digest=target))
    assert report(admin, fleet)["state"] == "current"
    with monkeypatch.context() as patch:
        patch.setattr(deployments, "now", lambda days=0: core.now(days - 1))
        assert report(admin, fleet)["state"] == "stale"
    # A heartbeat cannot invent a successful telemetry receipt.
    endpoint = success(admin.get(API + f"endpoints/{fleet['id']}"))
    assert not endpoint["last_seen"] and not endpoint["last_event"] and not endpoint["last_alert"]


def test_pin_is_scoped_to_the_effective_policy(admin, fleet):
    success(change(admin, fleet, pinned_version=1))
    first = success(sync(admin, fleet))
    success(sync(admin, fleet, digest=first["digest"]))
    replacement = policy(admin, name="Second policy")
    success(
        admin.patch(API + "endpoints", json={"ids": [fleet["id"]], "policy_id": replacement["id"]})
    )
    blocked = report(admin, fleet)
    assert blocked["state"] == "blocked"
    assert blocked["observed_policy_id"] == 1 and blocked["policy_id"] == replacement["id"]
    assert not success(sync(admin, fleet, digest=first["digest"]))["bundle"]
    success(change(admin, fleet, pinned_version=None))
    assert (
        unpack(success(sync(admin, fleet, digest=first["digest"])))["policy_id"]
        == replacement["id"]
    )
