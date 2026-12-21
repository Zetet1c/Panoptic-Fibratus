"""Bounded enrollment grants for one-time stock Fibratus setup."""

import re
import secrets
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, StringConstraints

from .auth import DB, Admin, Model
from .core import audit, digest, now
from .deployments import compile_overlay
from .fibratus import config
from .ingestion import source_token
from .inventory import validate

router = APIRouter(tags=["Sensor enrollment"])
SENSOR = "3.1.1"
# Console-only releases keep the existing verified Windows helper and checksum.
HELPER_VERSION = "0.2.0-rc.2"
RELEASES = "https://github.com/arhodges20/Panoptic-Fibratus/releases"
INSTALLER = f"{RELEASES}/download/v{HELPER_VERSION}/Panoptic-Enroll-windows-amd64.exe"


INSTALLER_HASH = Path(__file__).with_name("installer.sha256").read_text().split()[0]


def windows_command(origin, adopt=False):
    # Only the application-configured, validated HTTPS origin and the pinned
    # release are allowed into this copyable command. Never interpolate a grant.
    if not re.fullmatch(r"https://[a-zA-Z0-9.\[\]:-]+", origin):
        return ""
    mode = " -adopt" if adopt else ""
    return f"""& {{
  $ErrorActionPreference = 'Stop'
  $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
  if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{ throw 'Open PowerShell as administrator' }}
  $dir = New-Item -ItemType Directory -Path (Join-Path $env:ProgramFiles ([guid]::NewGuid().ToString()))
  $file = Join-Path $dir.FullName 'Panoptic-Enroll.exe'
  try {{
    Invoke-WebRequest -UseBasicParsing -Uri '{INSTALLER}' -OutFile $file
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne '{INSTALLER_HASH}') {{ throw 'Installer checksum mismatch' }}
    & $file -origin '{origin}'{mode}
  }} finally {{
    if (Test-Path -LiteralPath $file) {{ Remove-Item -LiteralPath $file }}
    [System.IO.Directory]::Delete($dir.FullName)
  }}
}}"""


def migrate(conn):
    conn.execute("""create table if not exists enrollment_tokens(
        id integer primary key autoincrement, token_hash text unique not null,
        name text not null, created text not null, expires text not null, revoked text,
        created_by text not null, max_uses integer not null,
        group_id integer references groups(id), policy_id integer references policies(id),
        policy_version integer)""")
    conn.execute("""create table if not exists enrollments(
        endpoint_id integer primary key references endpoints(id),
        token_id integer not null references enrollment_tokens(id),
        registered text not null, reported text, status text not null default 'registered',
        error text not null default '')""")
    conn.execute("create index if not exists registration_token on enrollments(token_id)")
    conn.execute("""create table if not exists pairings(
        id integer primary key autoincrement,hostname text not null collate nocase,
        proof_hash text not null unique,code text not null,created text not null,expires text not null,
        denied integer not null default 0,token_id integer unique references enrollment_tokens(id))""")
    conn.execute("create index if not exists pairing_expiry on pairings(expires)")


class Grant(Model):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=80)]
    hours: int = Field(24, ge=1, le=168, strict=True)
    max_uses: int = Field(1, ge=1, le=500, strict=True)
    group_id: int | None = Field(None, gt=0, lt=2**63)
    policy_id: int | None = Field(None, gt=0, lt=2**63)


class Host(Model):
    hostname: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$")


class Registration(Host):
    version: Literal["3.1.1"]
    credential: str = Field(pattern=r"^ps_[A-Za-z0-9_-]{43}$")


class Report(Host):
    status: Literal["configured", "failed"]
    error: Literal["", "install", "config", "validate", "service"] = ""


def ready(request):
    state = request.app.state
    if state.demo or not state.origin:
        return False
    try:
        config(state.origin, "placeholder", "detections")
    except ValueError:
        return False
    return True


def require_https(request):
    if not ready(request):
        raise HTTPException(403, "Enable private HTTPS on the production console first")


def grants(conn, tid=None):
    # Only public fields are selected. Do not return even a hash of an invitation.
    rows = conn.execute(
        """select t.id,t.name,t.created,t.expires,t.revoked,t.created_by,
        t.max_uses,t.group_id,t.policy_id,t.policy_version,g.name group_name,p.name policy_name
        from enrollment_tokens t left join groups g on g.id=t.group_id
        left join policies p on p.id=t.policy_id where ? is null or t.id=? order by t.id desc""",
        (tid, tid),
    )
    result = {r["id"]: dict(r, devices=[]) for r in rows}
    if tid and not result:
        raise HTTPException(404, "Enrollment token not found")
    for device in conn.execute(
        """select r.token_id,r.endpoint_id,h.hostname,r.registered,r.reported,
        r.status,r.error,h.last_seen from enrollments r join endpoints h on h.id=r.endpoint_id
        where ? is null or r.token_id=? order by r.registered desc""",
        (tid, tid),
    ):
        item = dict(device)
        result[item.pop("token_id")]["devices"].append(item)
    stamp = now()
    for grant in result.values():
        grant["uses"] = len(grant["devices"])
        if grant["revoked"]:
            state = "revoked"
        elif grant["expires"] <= stamp:
            state = "expired"
        elif grant["uses"] >= grant["max_uses"]:
            state = "exhausted"
        else:
            state = "active"
        grant["state"] = state
    return list(result.values())


@router.get("/enrollment-tokens")
def tokens(request: Request, conn: DB, user: Admin):
    conn.execute("begin")
    return {
        "items": grants(conn),
        "ready": ready(request),
        "command": windows_command(request.app.state.origin) if ready(request) else "",
        "adopt_command": windows_command(request.app.state.origin, True) if ready(request) else "",
        "origin": request.app.state.origin,
        "version": SENSOR,
        "installer_url": INSTALLER,
        "release_url": f"{RELEASES}/tag/v{HELPER_VERSION}",
    }


def rule_set(conn, pid, revision):
    if not pid:
        return []
    rules, error = compile_overlay(conn, pid, revision)
    if error:
        raise HTTPException(422, error)
    return rules


@router.post("/enrollment-tokens")
def issue(body: Grant, request: Request, conn: DB, user: Admin):
    require_https(request)
    conn.execute("begin immediate")
    token = "pe_" + secrets.token_urlsafe(32)
    tid = create_grant(conn, body, user, digest(token), now(-body.hours / 24))
    audit(conn, user, "enrollment.issued", f"Grant {tid} · {body.max_uses} uses · {body.hours}h")
    return {"invite": grants(conn, tid)[0], "token": token}


def create_grant(conn, body, user, token_hash, expires):
    validate(conn, body)
    pid = body.policy_id
    if not pid and body.group_id:
        pid = conn.execute("select policy_id from groups where id=?", (body.group_id,)).fetchone()[
            0
        ]
    revision = None
    if pid:
        revision = conn.execute(
            "select published_version from policies where id=?", (pid,)
        ).fetchone()[0]
        rule_set(conn, pid, revision)
    return conn.execute(
        """insert into enrollment_tokens
        (token_hash,name,created,expires,created_by,max_uses,group_id,policy_id,policy_version)
        values(?,?,?,?,?,?,?,?,?)""",
        (
            token_hash,
            body.name,
            now(),
            expires,
            user["username"],
            body.max_uses,
            body.group_id,
            pid,
            revision,
        ),
    ).lastrowid


@router.post("/enrollment-tokens/{tid}/revoke")
def revoke(tid: int, conn: DB, user: Admin):
    conn.execute("begin immediate")
    if conn.execute(
        "update enrollment_tokens set revoked=? where id=? and revoked is null", (now(), tid)
    ).rowcount:
        audit(conn, user, "enrollment.revoked", f"Grant {tid}")
    if tid <= 0:
        raise HTTPException(404, "Enrollment token not found")
    return grants(conn, tid)[0]


def available(body, request, conn):
    require_https(request)
    limiter = request.app.state.limiter
    auth = request.headers.get("authorization", "")
    match = re.fullmatch(r"Bearer (p[ea]_[A-Za-z0-9_-]{43})", auth)
    stamp = now()
    grant = (
        match
        and conn.execute(
            """select id,group_id,policy_id,policy_version from enrollment_tokens t
        where token_hash=? and revoked is null and expires>? and
        (? or exists(select 1 from pairings where token_id=t.id and hostname=?)) and
        (select count(*) from enrollments where token_id=t.id)<max_uses""",
            (digest(match[1]), stamp, match[1].startswith("pe_"), body.hostname),
        ).fetchone()
    )
    if not grant:
        limiter.check("invalid-enrollment", 120)
        raise HTTPException(401, "Enrollment token unavailable")
    if conn.execute("select 1 from endpoints where hostname=?", (body.hostname,)).fetchone():
        raise HTTPException(
            409, "Host already registered. Review the existing endpoint before adoption."
        )
    return grant


@router.post("/sensor/preflight")
def preflight(body: Host, request: Request, conn: DB):
    grant = available(body, request, conn)
    rule_set(conn, grant["policy_id"], grant["policy_version"])
    return {"ok": True}


@router.post("/sensor/enroll")
def register(body: Registration, request: Request, conn: DB):
    # Recheck atomically after the potentially long MSI installation.
    conn.execute("begin immediate")
    grant = available(body, request, conn)
    stamp = now()
    pid, revision = grant["policy_id"], grant["policy_version"]
    rules = rule_set(conn, pid, revision)
    eid = conn.execute(
        """insert into endpoints(hostname,created,group_id,policy_id,token_hash)
        values(?,?,?,?,?)""",
        (body.hostname, stamp, grant["group_id"], pid, digest(body.credential)),
    ).lastrowid
    tid = grant["id"]
    conn.execute(
        "insert into enrollments(endpoint_id,token_id,registered) values(?,?,?)", (eid, tid, stamp)
    )
    audit(conn, {"username": f"grant:{tid}"}, "enrollment.registered", f"Endpoint {eid}")
    return {
        "id": eid,
        "hostname": body.hostname,
        "version": SENSOR,
        "policy_id": pid or 0,
        "policy_version": revision or 0,
        "rules": rules,
    }


@router.post("/sensor/enrollment-status")
def report(body: Report, request: Request, conn: DB):
    require_https(request)
    auth = request.headers.get("authorization", "")
    conn.execute("begin immediate")
    row = (
        auth.startswith("Basic ")
        and conn.execute(
            """select h.hostname,h.id,r.reported
        from endpoints h join enrollments r on r.endpoint_id=h.id where h.token_hash=?""",
            (digest(source_token(auth)),),
        ).fetchone()
    )
    if not row:
        request.app.state.limiter.check("invalid-enrollment", 120)
        raise HTTPException(401, "Invalid enrollment credential")
    if body.hostname.lower() != row["hostname"].lower():
        raise HTTPException(403, "Enrollment hostname mismatch")
    if bool(body.error) != (body.status == "failed"):
        raise HTTPException(422, "Supply an error stage only for a failed installation")
    if row["reported"]:
        raise HTTPException(409, "Installation status already recorded")
    eid = row["id"]
    conn.execute(
        "update enrollments set reported=?,status=?,error=? where endpoint_id=?",
        (now(), body.status, body.error, eid),
    )
    if body.status == "configured":
        conn.execute("update endpoints set version=? where id=?", (SENSOR, eid))
    audit(conn, {"username": f"endpoint:{eid}"}, "enrollment." + body.status, body.error or SENSOR)
    return {"ok": True}
