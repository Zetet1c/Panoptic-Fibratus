import json
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import Field

from . import schemas
from .auth import DB, Admin, Model, SignedIn
from .core import access, audit, digest, now
from .fibratus import config
from .records import Ids, Paging, Tags, bulk

router = APIRouter(tags=["Inventory"])


def inventory():
    # The cutoff comes from the server clock, never from submitted sensor fields.
    cutoff = now(1)
    fresh = now(15 / 1440)
    return f"""select h.id,h.hostname,h.created,h.group_id,h.policy_id,h.mode,h.first_seen,h.last_seen,h.last_alert,h.last_event,
        h.ip,h.os,h.version,h.notes,h.tags,s.checked,s.service,s.error as check_error,s.managed,
        r.status as setup,r.error as setup_error,
        p.id effective_policy_id,p.published_version policy_version,
        (select reason from failures where endpoint_id=h.id order by id desc limit 1) last_issue,g.name group_name,p.name policy_name,
        case when last_seen is null then 'unknown' when last_seen<'{cutoff}' then 'stale' else 'active' end activity,
        case when last_failure>='{cutoff}' and (last_seen is null or last_failure>last_seen) then 'Degraded'
        when s.checked>='{fresh}' and (s.error<>'' or s.service<>'running') then 'Degraded'
        when s.checked>='{fresh}' and s.service='running' then 'Running'
        when s.managed=1 then 'Stale'
        when r.status='failed' then 'Degraded'
        when last_seen<'{cutoff}' then 'Stale' else 'Unknown' end health,
        (select count(*) from events where endpoint_id=h.id and category='alert') alerts,
        (select count(*) from events where endpoint_id=h.id and category<>'alert') events
        from endpoints h left join sensor_reports s on s.endpoint_id=h.id left join enrollments r on r.endpoint_id=h.id left join groups g on h.group_id=g.id left join policies p on p.id=coalesce(h.policy_id,g.policy_id)"""


def endpoint(row):
    result = dict(row)
    result["tags"] = json.loads(result["tags"])
    result["reason"] = {
        "Running": "Windows service reported running in the past 15 minutes. Rule execution is unverified.",
        "Stale": "No managed check-in for 15 minutes."
        if row["managed"]
        else "No accepted batch in 24 hours. Quiet and offline cannot be distinguished.",
        "Degraded": (
            "Sensor check failed at " + row["check_error"]
            if row["check_error"]
            else "Enrollment failed at " + row["setup_error"]
            if row["setup_error"]
            else row["last_issue"]
            or "Authenticated ingestion failed since the last accepted batch."
        ),
        "Unknown": "Traffic received. Sensor health is unverified."
        if row["last_seen"]
        else "Awaiting first accepted batch.",
    }[row["health"]]
    return result


@router.get("/endpoints", response_model=schemas.Result[schemas.Endpoint])
def endpoints(
    conn: DB,
    page: Paging,
    user: Annotated[dict, Depends(access("endpoints"))],
    group_id: int | None = None,
    health: str = "",
    activity: str = "",
):
    return page.run(
        conn,
        inventory(),
        "hostname created first_seen last_seen checked alerts events health group_name policy_name mode",
        "hostname group_name policy_name tags notes ip",
        {"group_id": group_id, "health": health, "activity": activity},
        "created",
        endpoint,
    )


@router.get("/endpoints/{eid}")
def host(eid: int, conn: DB, user: SignedIn):
    row = conn.execute(inventory() + " where h.id=?", (eid,)).fetchone()
    if not row:
        raise HTTPException(404, "Unknown endpoint")
    # The enrollment grant freezes a revision. Even its name may have changed since.
    snapshot = conn.execute(
        """select t.policy_id enrollment_policy_id,t.policy_version enrollment_policy_version,
        json_extract(r.document,'$.name') enrollment_policy_name
        from enrollments e join enrollment_tokens t on t.id=e.token_id
        left join revisions r on r.kind='policies' and r.item_id=t.policy_id
        and r.version=t.policy_version where e.endpoint_id=?""",
        (eid,),
    ).fetchone()
    return endpoint(row) | (
        dict(snapshot)
        if snapshot
        else dict(
            enrollment_policy_id=None, enrollment_policy_version=None, enrollment_policy_name=None
        )
    )


@router.get("/groups")
def groups(conn: DB, user: SignedIn):
    return {
        "items": [
            dict(r)
            for r in conn.execute("""select g.*,p.name policy_name,count(h.id) count from groups g
        left join policies p on g.policy_id=p.id left join endpoints h on g.id=h.group_id group by g.id order by g.name""")
        ]
    }


class Group(Model):
    name: str = Field(min_length=1, max_length=100, pattern=r".*\S.*")
    policy_id: int | None = None


def validate(conn, body):
    if (
        body.policy_id is not None
        and not conn.execute(
            "select 1 from policies where id=? and published_version is not null", (body.policy_id,)
        ).fetchone()
    ):
        raise HTTPException(422, "Choose a published policy")
    if (
        getattr(body, "group_id", None) is not None
        and not conn.execute("select 1 from groups where id=?", (body.group_id,)).fetchone()
    ):
        raise HTTPException(422, "Unknown group")


@router.post("/groups")
def create_group(body: Group, conn: DB, user: Admin):
    validate(conn, body)
    gid = conn.execute(
        "insert into groups(name,policy_id) values(?,?)", (body.name.strip(), body.policy_id)
    ).lastrowid
    audit(conn, user, "group.created", gid)
    return {"id": gid}


@router.patch("/groups/{gid}")
def edit_group(gid: int, body: Group, conn: DB, user: Admin):
    validate(conn, body)
    if not conn.execute(
        "update groups set name=?,policy_id=? where id=?", (body.name.strip(), body.policy_id, gid)
    ).rowcount:
        raise HTTPException(404, "Unknown group")
    audit(conn, user, "group.updated", gid)
    return {"id": gid}


class Connection(Model):
    origin: str = Field(max_length=255)
    ca: str = ""


class NewEndpoint(Connection):
    hostname: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$")
    mode: Literal["detections", "raw"] = "detections"
    group_id: int | None = None
    policy_id: int | None = None


class EditEndpoint(Model):
    ids: Ids
    group_id: int | None = None
    policy_id: int | None = None
    notes: str | None = Field(None, max_length=8000)
    tags: Tags | None = None


def generate(request, body, mode):
    token = "demo-disabled" if request.app.state.demo else "ps_" + secrets.token_urlsafe(32)
    try:
        fragment = config(body.origin, token, mode, body.ca)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"token": token, "config": fragment}, None if request.app.state.demo else digest(token)


@router.post("/endpoints")
def create_endpoint(body: NewEndpoint, request: Request, conn: DB, user: Admin):
    validate(conn, body)
    result, hashed = generate(request, body, body.mode)
    result["id"] = conn.execute(
        "insert into endpoints(hostname,mode,group_id,policy_id,created,token_hash) values(?,?,?,?,?,?)",
        (body.hostname, body.mode, body.group_id, body.policy_id, now(), hashed),
    ).lastrowid
    audit(conn, user, "endpoint.created", body.hostname + " " + body.mode)
    return result


@router.post("/endpoints/{eid}/rotate")
def rotate(eid: int, body: Connection, request: Request, conn: DB, user: Admin):
    row = host(eid, conn, user)
    result, hashed = generate(request, body, row["mode"])
    conn.execute("update endpoints set token_hash=?,version='' where id=?", (hashed, eid))
    # Keep the rollout selection, but require fresh evidence under the new enrollment.
    conn.execute(
        """update deployments set heartbeat=null,observed_digest=null,
        failed_digest=null,error=null where endpoint_id=?""",
        (eid,),
    )
    conn.execute("delete from offers where endpoint_id=?", (eid,))
    conn.execute("delete from sensor_reports where endpoint_id=?", (eid,))
    audit(conn, user, "endpoint.rotated", eid)
    return {**result, "id": eid}


@router.patch("/endpoints")
def update(body: EditEndpoint, conn: DB, user: Admin):
    validate(conn, body)
    return bulk(conn, user, body, "endpoints")
