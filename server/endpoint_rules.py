"""Stock sensor inventory, scoped decisions and pull-based delivery."""

import json
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, StrictBool, StringConstraints

from .auth import DB, Admin, Model, SignedIn
from .core import audit, digest, now
from .deployments import compile_rules
from .enrollment import Host, require_https, rule_set
from .ingestion import source_token

router = APIRouter(tags=["Endpoint rules"])
STOCK = json.loads(Path(__file__).with_name("stock.json").read_text())
UID = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")]
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Scope = Literal["host", "group"]


def migrate(conn):
    conn.execute("""create table if not exists rule_choices(
        scope text,target integer,uid text,enabled integer,definition text,revision integer,
        primary key(scope,target,uid))""")
    conn.execute("""create table if not exists sensor_reports(
        endpoint_id integer primary key references endpoints(id),checked text,service text,
        observed text,error text,managed integer)""")


class CheckIn(Host):
    version: Literal["3.1.1"]
    service: Literal["running", "stopped", "unknown"]
    observed: dict[UID, Hash] | None = Field(default=None, max_length=198)
    error: Literal["", "inventory", "validate", "service", "config"] = ""
    managed: StrictBool


class Change(Model):
    scope: Scope
    target: int = Field(gt=0, lt=2**63)
    uid: UID
    enabled: StrictBool | None
    revision: int | None = None


HOSTS = """select h.id,h.hostname,h.group_id,h.mode,e.status,t.policy_id,t.policy_version,
s.checked,s.service,s.error,s.observed,s.managed
from endpoints h left join enrollments e on e.endpoint_id=h.id
left join enrollment_tokens t on t.id=e.token_id
left join sensor_reports s on s.endpoint_id=h.id"""


def targets(conn, scope, target):
    if scope == "group":
        if not conn.execute("select 1 from groups where id=?", (target,)).fetchone():
            raise HTTPException(404, "Unknown group")
        return conn.execute(HOSTS + " where h.group_id=? order by h.hostname", (target,)).fetchall()
    rows = conn.execute(HOSTS + " where h.id=?", (target,)).fetchall()
    if not rows:
        raise HTTPException(404, "Unknown endpoint")
    return rows


def choices(conn, scope, target):
    return {
        r["uid"]: r
        for r in conn.execute(
            "select * from rule_choices where scope=? and target=?", (scope, target)
        )
    }


def desired(conn, h):
    # The enrollment policy is a snapshot. A later edit must be deliberately deployed.
    custom = {r["id"]: r for r in rule_set(conn, h["policy_id"], h["policy_version"])}
    disabled = set()
    for uid, r in (choices(conn, "group", h["group_id"]) | choices(conn, "host", h["id"])).items():
        if uid in STOCK:
            if not r["enabled"] and not STOCK[uid]["protected"]:
                disabled.add(uid)
        elif r["enabled"]:
            custom[uid] = json.loads(r["definition"])
        else:
            custom.pop(uid, None)
    if len(custom) > 64 or STOCK.keys() & custom.keys():
        raise HTTPException(
            422, "A sensor would exceed 64 custom rules or reuse a built-in rule ID."
        )
    return disabled, custom


def signature(r):
    return digest(
        "\n".join(r[k] for k in ("id", "name", "condition", "severity", "tactic", "technique"))
    )


def library(conn):
    items = {
        uid: dict(
            rule,
            source="Built-in",
            revision=None,
            reason="Response action" if rule["protected"] else "",
        )
        for uid, rule in STOCK.items()
    }
    for r in conn.execute("""select a.id,a.uid,a.published_version v,b.document from rules a
        join revisions b on b.kind='rules' and b.item_id=a.id and b.version=a.published_version"""):
        doc = json.loads(r["document"])
        rules, issue = compile_rules(conn, {r["id"]: r["v"]})
        if r["uid"] in STOCK:
            continue
        items[r["uid"]] = dict(
            name=doc["name"],
            description=doc.get("description", ""),
            source="Custom",
            severity=doc.get("severity", "medium"),
            technique=rules[0]["technique"] if rules else "",
            revision=r["v"],
            reason=issue,
        )
    return items


@router.get("/endpoint-rules")
def coverage(conn: DB, user: SignedIn, scope: Scope = "host", target: int = 0):
    conn.execute("begin")
    hosts = targets(conn, scope, target) if target else []
    overrides = choices(conn, scope, target)
    items = library(conn)
    for uid, item in items.items():
        override = overrides.get(uid)
        item.update(
            uid=uid,
            override=bool(override["enabled"]) if override else None,
            pinned=override["revision"] if override else None,
            desired=0,
            observed=0,
            pending=0,
        )
    sensors = []
    for h in hosts:
        disabled, custom = desired(conn, h)
        observed = json.loads(h["observed"]) if h["observed"] else None
        pending = 0
        for uid, item in items.items():
            want = uid in custom or uid in STOCK and uid not in disabled
            item["desired"] += int(want)
            if observed is not None:
                item["observed"] += int(uid in observed)
                if (
                    want != (uid in observed)
                    or uid in custom
                    and observed.get(uid) != signature(custom[uid])
                ):
                    item["pending"] += 1
                    pending += 1
        sensors.append(
            {
                k: h[k]
                for k in ("id", "hostname", "status", "checked", "service", "managed", "error")
            }
            | {"known": observed is not None, "pending": pending}
        )
    return {"items": list(items.values()), "sensors": sensors}


@router.post("/endpoint-rules")
def change(body: Change, conn: DB, user: Admin):
    conn.execute("begin immediate")
    hosts = targets(conn, body.scope, body.target)
    key = (body.scope, body.target, body.uid)
    if body.enabled is None:
        conn.execute("delete from rule_choices where scope=? and target=? and uid=?", key)
    else:
        definition = None
        if body.uid in STOCK:
            if STOCK[body.uid]["protected"] or body.revision is not None:
                raise HTTPException(422, "Response rules and stock revisions are read-only")
        else:
            row = conn.execute(
                "select id,published_version from rules where uid=?", (body.uid,)
            ).fetchone()
            if not row or not body.revision or row["published_version"] != body.revision:
                raise HTTPException(409, "Refresh the published rule before deploying")
            if body.enabled:
                rules, error = compile_rules(conn, {row["id"]: body.revision})
                if error:
                    raise HTTPException(422, error)
                definition = json.dumps(rules[0])
        conn.execute(
            "insert or replace into rule_choices values(?,?,?,?,?,?)",
            (*key, int(body.enabled), definition, body.revision),
        )
        for host in hosts:
            desired(conn, host)
        if (
            conn.execute(
                "select count(*) from rule_choices where scope=? and target=? and enabled=1 and definition is not null",
                key[:2],
            ).fetchone()[0]
            > 64
        ):
            raise HTTPException(422, "Maximum 64 custom rules per scope")
    audit(
        conn,
        user,
        "rules.scoped",
        f"{body.scope} {body.target} · {body.uid} · v{body.revision} · {body.enabled}",
    )
    return {"ok": True}


@router.post("/sensor/check-in")
def check_in(body: CheckIn, request: Request, conn: DB):
    require_https(request)
    auth = request.headers.get("authorization", "")
    conn.execute("begin immediate")
    h = (
        auth.startswith("Basic ")
        and conn.execute(
            HOSTS + " where h.token_hash=? and h.mode='detections'",
            (digest(source_token(auth)),),
        ).fetchone()
    )
    if not h:
        request.app.state.limiter.check("invalid-enrollment", 120)
        raise HTTPException(401, "Invalid enrollment credential")
    if h["hostname"].lower() != body.hostname.lower():
        raise HTTPException(403, "Enrollment hostname mismatch")
    request.app.state.limiter.check(("inventory", h["id"]), 12)
    if h["managed"] != body.managed:
        audit(
            conn,
            {"username": f"endpoint:{h['id']}"},
            "sensor.check-in",
            "managed" if body.managed else "inventory",
        )
    conn.execute("update endpoints set version=? where id=?", (body.version, h["id"]))
    conn.execute(
        "insert or replace into sensor_reports values(?,?,?,?,?,?)",
        (
            h["id"],
            now(),
            body.service,
            json.dumps(body.observed) if body.observed is not None else None,
            body.error,
            body.managed,
        ),
    )
    if not body.managed or body.service != "running" or body.observed is None or body.error:
        return {"apply": False}
    disabled, custom = desired(conn, h)
    return {"apply": True, "disabled": sorted(disabled), "rules": list(custom.values())}
