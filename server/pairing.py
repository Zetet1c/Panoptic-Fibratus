"""Interactive Windows setup. A device-generated proof never appears in the kit or admin UI."""

import re
import secrets
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field

from .auth import DB, Admin, Model
from .core import audit, digest, now
from .enrollment import Grant, Host, create_grant, require_https
from .kit import metadata

router = APIRouter(tags=["Sensor enrollment"])
WINDOW = 10 / (24 * 60)


class Pair(Host):
    version: Literal["3.1.1"]


class Approval(Model):
    code: str = Field(pattern=r"^[0-9]{8}$")
    group_id: int | None = Field(None, gt=0, lt=2**63)


def check_free(conn, hostname):
    if conn.execute("select 1 from endpoints where hostname=?", (hostname,)).fetchone():
        raise HTTPException(409, "Already registered. Review the existing endpoint.")


@router.post("/sensor/pair")
def pair(body: Pair, request: Request, conn: DB):
    require_https(request)
    limiter = request.app.state.limiter
    limiter.check("pair-poll", 1500)
    match = re.fullmatch(r"Bearer (pa_[A-Za-z0-9_-]{43})", request.headers.get("authorization", ""))
    if not match:
        raise HTTPException(401, "Missing pairing proof")
    proof = digest(match[1])
    conn.execute("begin immediate")
    stamp = now()
    row = conn.execute(
        """select p.*,t.revoked from pairings p left join enrollment_tokens t on t.id=p.token_id
        where p.proof_hash=?""",
        (proof,),
    ).fetchone()
    if row:
        if (
            row["hostname"] != body.hostname
            or row["denied"]
            or row["revoked"]
            or row["expires"] <= stamp
        ):
            raise HTTPException(410, "Pairing unavailable")
        check_free(conn, body.hostname)
        return {"id": row["id"], "code": row["code"], "approved": row["token_id"] is not None}

    limiter.check("pair-start", 30)
    check_free(conn, body.hostname)
    if (
        conn.execute(
            "select count(*) from pairings where expires>? and not denied and token_id is null",
            (stamp,),
        ).fetchone()[0]
        >= 64
    ):
        raise HTTPException(429, "Too many pending requests")
    code = f"{secrets.randbelow(100_000_000):08d}"
    added = conn.execute(
        "insert into pairings(hostname,proof_hash,code,created,expires) values(?,?,?,?,?)",
        (body.hostname, proof, code, stamp, now(-WINDOW)),
    )
    return {"id": added.lastrowid, "code": code, "approved": False}


@router.get("/pairings")
def requests(request: Request, conn: DB, user: Admin):
    require_https(request)
    rows = conn.execute(
        """select p.id,p.hostname,p.created,p.expires,e.endpoint_id,h.last_seen,
        coalesce(nullif(e.error,''),s.error,'') error,s.checked,s.service,s.managed,
        case when e.status is not null then e.status
             when p.denied then 'denied' when t.revoked is not null then 'revoked'
             when p.expires<=? then 'expired' when p.token_id is not null then 'approved'
             else 'pending' end state
        from pairings p left join enrollment_tokens t on p.token_id=t.id
        left join enrollments e on e.token_id=p.token_id
        left join endpoints h on h.id=e.endpoint_id
        left join sensor_reports s on s.endpoint_id=h.id
        where p.created>? order by state='pending' desc,p.id desc limit 100""",
        (now(), now(1 / 24)),
    )
    return {
        **metadata(request),
        "items": [dict(r, managed=bool(r["managed"]) if r["checked"] else None) for r in rows],
    }


def pending(conn, pid):
    conn.execute("begin immediate")
    row = conn.execute(
        "select * from pairings where id=? and token_id is null and not denied and expires>?",
        (pid, now()),
    ).fetchone()
    if not row:
        raise HTTPException(409, "Request expired or already handled. Refresh the list.")
    return row


@router.post("/pairings/{pid}/approve")
def approve(pid: int, body: Approval, request: Request, conn: DB, user: Admin):
    require_https(request)
    request.app.state.limiter.check(("pair-approve", user["id"]), 30)
    row = pending(conn, pid)
    if not secrets.compare_digest(row["code"], body.code):
        raise HTTPException(
            422, "Code does not match. Check the hostname and the Windows setup window."
        )
    check_free(conn, row["hostname"])
    # Only the device that generated this proof can use the one-use, host-bound grant.
    expires = now(-WINDOW)
    grant = Grant(name=("Windows · " + row["hostname"])[:80], group_id=body.group_id)
    tid = create_grant(conn, grant, user, row["proof_hash"], expires)
    conn.execute("update pairings set token_id=?,expires=? where id=?", (tid, expires, pid))
    audit(conn, user, "pairing.approved", f"Request {pid} · {row['hostname']} · Grant {tid}")
    return {"ok": True}


@router.post("/pairings/{pid}/deny")
def deny(pid: int, request: Request, conn: DB, user: Admin):
    require_https(request)
    row = pending(conn, pid)
    conn.execute("update pairings set denied=1,code='' where id=?", (pid,))
    audit(conn, user, "pairing.denied", f"Request {pid} · {row['hostname']}")
    return {"ok": True}
