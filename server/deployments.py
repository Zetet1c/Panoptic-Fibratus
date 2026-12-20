"""Opt-in, additive native rule delivery. A download never implies activation."""

import json
import re
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from .auth import DB, Admin, Model, SignedIn
from .core import audit, digest, now
from .ingestion import source_token
from .records import Ids

router = APIRouter(tags=["Policy deployments"])
STALE_SECONDS = 300
CONDITION = re.compile(
    r"evt\.name = '(?:CreateProcess|TerminateProcess)'"
    r"(?: and ps\.(?:name|parent\.name|exe|cmdline) (?:=|~=|contains|icontains) '[A-Za-z0-9 ._:/@+,-]{1,120}'){1,7}"
)


def migrate(conn):
    conn.execute("""create table if not exists deployments(
        endpoint_id integer primary key references endpoints(id), enabled integer,
        pinned_policy integer, pinned_version integer,
        heartbeat text, observed_digest text, failed_digest text, error text)""")
    conn.execute("""create table if not exists offers(
        endpoint_id integer references endpoints(id), hash text, policy_id integer,
        revision integer, primary key(endpoint_id,hash))""")
    conn.execute("""create table if not exists deployment_history(
        id integer primary key, endpoint_id integer references endpoints(id),
        timestamp text, state text, detail text)""")
    conn.execute(
        "create index if not exists history_endpoint on deployment_history(endpoint_id,id)"
    )


BASE = """select h.id,h.hostname,h.group_id,h.mode,h.version,g.name group_name,
 p.id policy_id,p.name policy_name,p.published_version latest_version,
 d.enabled,d.pinned_policy,d.pinned_version,d.heartbeat,d.observed_digest,
 d.failed_digest,d.error,o.policy_id observed_policy_id,o.revision observed_version
 from endpoints h left join groups g on h.group_id=g.id
 left join policies p on p.id=coalesce(h.policy_id,g.policy_id)
 left join deployments d on d.endpoint_id=h.id
 left join offers o on o.endpoint_id=h.id and o.hash=d.observed_digest"""


def get_row(conn, eid):
    row = conn.execute(BASE + " where h.id=?", (eid,)).fetchone()
    if not row:
        raise HTTPException(404, "Unknown endpoint")
    return dict(row)


def compile_overlay(conn, policy_id, revision):
    if not policy_id or not revision:
        return [], "Assign a published policy to this endpoint or its group."
    row = conn.execute(
        """select document from revisions where kind='policies'
        and item_id=? and version=? and published=1""",
        (policy_id, revision),
    ).fetchone()
    if not row:
        return [], "Choose a published policy revision."
    return compile_rules(conn, json.loads(row[0])["rules"])


def compile_rules(conn, revisions):
    rules = []
    for rid, v in sorted(revisions.items(), key=lambda kv: int(kv[0])):
        row = conn.execute(
            """select document from revisions where kind='rules'
            and item_id=? and version=? and published=1""",
            (rid, v),
        ).fetchone()
        if not row:
            return [], "Missing published rule revision."
        doc = json.loads(row[0])
        if doc.get("enabled", True) is False:
            continue
        labels = doc.get("labels", {})
        item = {
            "id": doc["id"],
            "name": doc["name"],
            "condition": doc["condition"].strip(),
            "severity": doc.get("severity", "medium"),
            "tactic": labels.get("tactic.name") or labels.get("tactic.id", ""),
            "technique": labels.get("subtechnique.id") or labels.get("technique.id", ""),
        }
        if "action" in doc or not CONDITION.fullmatch(item["condition"]):
            return [], f"Rule {rid} v{v} falls outside the supported process rule subset."
        if (
            not re.fullmatch(r"[A-Za-z0-9 ._:/@+(),-]{3,160}", item["name"])
            or not re.fullmatch(r"[A-Za-z0-9 -]{0,80}", item["tactic"])
            or not re.fullmatch(r"(?:T[0-9]{4}(?:\.[0-9]{3})?)?", item["technique"])
        ):
            return [], f"Rule {rid} v{v} has unsupported metadata."
        rules.append(item)
    if not 1 <= len(rules) <= 64:
        return [], "Managed policies require 1–64 enabled rules."
    return rules, ""


def snapshot(conn, row, cache):
    """Resolve the effective assignment and never silently clear on an invalid publication."""

    def build(version):
        if row["mode"] != "detections":
            return [], "Only detection-mode enrollments can load managed rules."
        key = (row["policy_id"], version)
        if key not in cache:
            cache[key] = compile_overlay(conn, *key)
        return cache[key]

    latest, issue = build(row["latest_version"])
    manual = row["enabled"] is None
    enabled = bool(row["enabled"])
    pin = row["pinned_version"]
    version = pin or row["latest_version"] if enabled else None
    rules, block = (latest, issue) if enabled else ([], "")
    if enabled and pin:
        if row["pinned_policy"] != row["policy_id"]:
            rules, block = [], "Assignment changed. Review the new policy and choose a revision."
        else:
            rules, block = build(pin)
    bundle = ""
    if not manual and not block:
        bundle = json.dumps(
            {
                "hostname": row["hostname"],
                "policy_id": row["policy_id"] if enabled else 0,
                "version": version or 0,
                "rules": rules,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    desired = digest(bundle) if bundle else None
    if manual:
        state, reason = "manual", "Automatic delivery has never been enabled."
    elif block:
        state, reason = "blocked", block
    elif row["heartbeat"] and row["heartbeat"] < now(STALE_SECONDS / 86400):
        state, reason = "stale", "No management heartbeat for over five minutes."
    elif row["failed_digest"] == desired:
        state, reason = (
            "failed",
            "Sensor rejected this delivery (" + row["error"] + "). Retrying automatically.",
        )
    elif row["observed_digest"] == desired:
        state, reason = (
            ("current", "Sensor reports the requested rule digest active.")
            if enabled
            else ("cleared", "Sensor reports no managed rules active.")
        )
    else:
        state, reason = "pending", "Waiting for a matching report from the native extension."
    result = {k: v for k, v in row.items() if k not in {"pinned_policy", "failed_digest", "error"}}
    result.update(
        enabled=enabled,
        eligible=not issue,
        issue=issue,
        desired_version=version,
        desired_digest=desired,
        state=state,
        reason=reason,
        rule_count=len(rules),
    )
    return result, bundle


def history(conn, eid, state, detail):
    conn.execute(
        "insert into deployment_history(endpoint_id,timestamp,state,detail) values(?,?,?,?)",
        (eid, now(), state, detail),
    )


@router.get("/deployments")
def deployments(conn: DB, user: SignedIn):
    cache = {}
    conn.execute("begin")
    items = [
        snapshot(conn, dict(row), cache)[0] for row in conn.execute(BASE + " order by h.hostname")
    ]
    return {"items": items, "total": len(items)}


@router.get("/deployments/{eid}")
def detail(eid: int, conn: DB, user: SignedIn):
    conn.execute("begin")
    item, _ = snapshot(conn, get_row(conn, eid), {})
    item["versions"] = [
        r[0]
        for r in conn.execute(
            """select version from revisions where kind='policies' and item_id=? and published=1 order by version desc""",
            (item["policy_id"],),
        )
    ]
    item["history"] = [
        dict(r)
        for r in conn.execute(
            """select timestamp,state,detail from deployment_history where endpoint_id=? order by id desc limit 50""",
            (eid,),
        )
    ]
    return item


class Deployment(Model):
    ids: Ids
    enabled: bool
    pinned_version: int | None = Field(None, ge=1, lt=2**31)


@router.post("/deployments")
def configure(body: Deployment, conn: DB, user: Admin):
    if not body.enabled and body.pinned_version:
        raise HTTPException(422, "Clearing cannot pin a revision")
    conn.execute("begin immediate")
    targets = [get_row(conn, eid) for eid in sorted(set(body.ids))]
    if body.pinned_version and len({r["policy_id"] for r in targets}) != 1:
        raise HTTPException(422, "Pin revisions on one policy at a time")
    cache = {}
    for row in targets:
        eid = row["id"]
        if row["mode"] != "detections":
            raise HTTPException(422, "Raw enrollments cannot use managed policies")
        pin = body.pinned_version
        policy = row["policy_id"] if pin else None
        if body.enabled:
            key = (row["policy_id"], pin or row["latest_version"])
            if key not in cache:
                cache[key] = compile_overlay(conn, *key)
            if cache[key][1]:
                raise HTTPException(422, f"{row['hostname']}: {cache[key][1]}")
        conn.execute(
            """insert into deployments(endpoint_id,enabled,pinned_policy,pinned_version)
            values(?,?,?,?) on conflict(endpoint_id) do update set enabled=excluded.enabled,
            pinned_policy=excluded.pinned_policy,pinned_version=excluded.pinned_version""",
            (eid, body.enabled, policy, pin),
        )
        action = (
            f"Pin policy {policy} v{pin}"
            if pin
            else ("Follow assigned policy" if body.enabled else "Clear managed rules")
        )
        history(conn, eid, "requested", f"{user['username']} · {action}")
        audit(conn, user, "deployment.requested", f"Endpoint {eid} · {action}")
    return {"updated": len(targets)}


class Report(Model):
    hostname: str = Field(min_length=1, max_length=253)
    version: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 ._+/-]+$")
    digest: str = Field("", pattern=r"^([0-9a-f]{64})?$")
    failed_digest: str = Field("", pattern=r"^([0-9a-f]{64})?$")
    error: Literal["", "compile", "cache", "invalid"] = ""


class Offer(Model):
    bundle: str
    digest: str


@router.post("/sensor/sync", response_model=Offer)
def sync(body: Report, request: Request, conn: DB):
    state = request.app.state
    if state.demo:
        raise HTTPException(403, "Demo cannot synchronize")
    auth = request.headers.get("authorization", "")
    hashed = digest(source_token(auth)) if auth.startswith("Basic ") else None
    host = conn.execute(
        "select id,hostname,mode from endpoints where token_hash=?", (hashed,)
    ).fetchone()
    if not host:
        state.limiter.check("invalid-source", 120)
        raise HTTPException(401, "Invalid sensor credential")
    eid = host["id"]
    state.limiter.check(("sync", eid), 12)
    if host["mode"] != "detections" or host["hostname"].lower() != body.hostname.lower():
        raise HTTPException(403, "Check enrollment mode and hostname")
    if bool(body.failed_digest) != bool(body.error):
        raise HTTPException(422, "Include both failed digest and reason")
    conn.execute("begin immediate")
    if not conn.execute(
        "update endpoints set version=? where id=? and token_hash=?", (body.version, eid, hashed)
    ).rowcount:
        raise HTTPException(401, "Credential changed")
    row = get_row(conn, eid)
    item, bundle = snapshot(conn, row, {})
    desired = item["desired_digest"]

    def offered(value):
        return (
            value
            and conn.execute(
                "select 1 from offers where endpoint_id=? and hash=?", (eid, value)
            ).fetchone()
        )

    observed = body.digest if offered(body.digest) else None
    failed = body.failed_digest if offered(body.failed_digest) else None
    conn.execute(
        """insert into deployments(endpoint_id,heartbeat,observed_digest,failed_digest,error)
        values(?,?,?,?,?) on conflict(endpoint_id) do update set heartbeat=excluded.heartbeat,
        observed_digest=excluded.observed_digest,failed_digest=excluded.failed_digest,error=excluded.error""",
        (eid, now(), observed, failed, body.error if failed else ""),
    )
    if not row["heartbeat"] or row["heartbeat"] < now(STALE_SECONDS / 86400):
        history(conn, eid, "connected", "Received native extension heartbeat")
    if failed and (failed != row["failed_digest"] or row["error"] != body.error):
        history(conn, eid, "failed", f"{body.error} · {failed}")
    if observed and (observed != row["observed_digest"] or row["failed_digest"] and not failed):
        history(conn, eid, "reported", f"Active digest {observed}")
    if not desired or (observed == desired and not failed):
        return Offer(bundle="", digest="")
    if conn.execute(
        """insert or ignore into offers(endpoint_id,hash,policy_id,revision) values(?,?,?,?)""",
        (eid, desired, item["policy_id"] if item["enabled"] else None, item["desired_version"]),
    ).rowcount:
        history(
            conn,
            eid,
            "offered",
            f"Policy {item['policy_id']} v{item['desired_version']} · {desired}"
            if item["enabled"]
            else "Clear managed rules · " + desired,
        )
    return Offer(bundle=bundle, digest=desired)
