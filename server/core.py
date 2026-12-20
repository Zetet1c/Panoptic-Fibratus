"""Database lifecycle, request identity and access policy."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyCookie, HTTPBearer

VERSION = "0.2.0-rc.2"
ROOT = Path(__file__).resolve().parents[1]


def now(days=0):
    return (
        (datetime.now(UTC) - timedelta(days=days))
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def connect(path):
    conn = sqlite3.connect(path, timeout=5, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("pragma foreign_keys=ON")
    return conn


def migrate(conn):
    from . import deployments, endpoint_rules, enrollment, investigations, rules

    version = conn.execute("pragma user_version").fetchone()[0]
    if version > 5:
        raise RuntimeError("Database is newer than this server")
    if version == 0:
        conn.executescript("""
        BEGIN IMMEDIATE;
        create table users(id integer primary key, username text unique collate nocase, password text not null, role text not null, disabled integer default 0);
        create table sessions(hash text primary key, user_id integer references users(id), expires text not null);
        create table keys(id integer primary key, name text, hash text unique, scopes text, created text, last_used text, revoked integer default 0);
        create table audit(id integer primary key autoincrement,timestamp text,username text,action text,detail text);
        create table groups(id integer primary key,name text unique collate nocase,policy_id integer references policies(id));
        create table endpoints(
            id integer primary key autoincrement, hostname text unique collate nocase,
            group_id integer references groups(id),policy_id integer references policies(id),
            mode text default 'detections',created text,first_seen text,last_seen text,last_alert text,last_event text,
            notes text default '', tags text default '[]',ip text default '',version text default '',os text default '',
            token_hash text unique,last_failure text);
        create table events(
            id integer primary key autoincrement,endpoint_id integer not null references endpoints(id),
            timestamp text not null,received text not null,category text not null,name text not null,
            severity text default 'unknown',process text default '',parent text default '',command_line text default '',
            username text default '',tactic text default '',technique text default '',action text default '',
            pid integer,ppid integer,status text default 'New',assignee text default '',tags text default '[]',
            raw text not null,fingerprint text unique);
        create index idx_event_endpoint on events(endpoint_id,category,id);
        create index idx_event_time on events(timestamp,category);
        create index idx_event_received on events(received);
        create index idx_event_category on events(category,id);
        create table comments(id integer primary key,event_id integer references events(id) on delete cascade,username text,timestamp text,body text);
        create index idx_comments_event on comments(event_id);
        create table failures(id integer primary key,endpoint_id integer references endpoints(id),timestamp text,reason text);
        create index idx_failure_time on failures(timestamp);
        create index idx_audit_time on audit(timestamp);
        """)
    else:
        conn.execute("begin immediate")
    rules.migrate(conn)
    deployments.migrate(conn)
    investigations.migrate(conn)
    enrollment.migrate(conn)
    endpoint_rules.migrate(conn)
    conn.execute("pragma user_version=5")
    conn.commit()


def initialize(state):
    state.data = Path(os.getenv("PANOPTIC_DATA", "data"))
    state.data.mkdir(mode=0o700, parents=True, exist_ok=True)
    state.demo = os.getenv("PANOPTIC_DEMO", "0") == "1"
    state.origin = os.getenv("PANOPTIC_ORIGIN", "").rstrip("/")
    if state.origin and not state.origin.startswith("https://"):
        raise RuntimeError("PANOPTIC_ORIGIN must use https")
    state.path = state.data / ("demo.db" if state.demo else "panoptic.db")
    state.token = state.data / "setup-token"
    state.retention = int(os.getenv("PANOPTIC_RETENTION_DAYS", "90"))
    state.raw = int(os.getenv("PANOPTIC_RAW_DAYS", "7"))
    if not (1 <= state.retention <= 3650 and 1 <= state.raw <= 3650):
        raise RuntimeError("Retention must be 1–3650 days")
    state.limiter = Limiter()
    with closing(connect(state.path)) as conn, conn:
        conn.execute("pragma journal_mode=WAL")
        migrate(conn)
        if state.demo:
            from .demo import seed

            conn.execute(
                "insert or ignore into users(username,password,role) values('demo','!','admin')"
            )
            seed(conn)
        elif not conn.execute("select 1 from users limit 1").fetchone():
            if not state.token.exists():
                with os.fdopen(
                    os.open(state.token, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
                ) as f:
                    print(secrets.token_urlsafe(32), file=f)
        else:
            state.token.unlink(missing_ok=True)
    prune(state)


def prune(state):
    with closing(connect(state.path)) as conn, conn:
        conn.execute("delete from sessions where expires<=?", (now(),))
        conn.execute("delete from pairings where expires<?", (now(1),))
        for op, days in (("=", state.retention), ("<>", state.raw)):
            conn.execute(
                f"delete from events where category {op} 'alert' and received<?", (now(days),)
            )
        conn.execute(
            "delete from investigations where coalesce(closed,expires)<?", (now(state.retention),)
        )
        for table in ("audit", "failures", "deployment_history"):
            conn.execute(f"delete from {table} where timestamp<?", (now(state.retention),))


def db(request: Request):
    with closing(connect(request.app.state.path)) as conn, conn:
        yield conn


def audit(conn, user, action, detail=""):
    conn.execute(
        "insert into audit(timestamp,username,action,detail) values(?,?,?,?)",
        (now(), user["username"], action, str(detail)[:1024]),
    )


class Limiter:
    """Single process, fixed one-minute windows. Never index by an unverified credential."""

    def __init__(self):
        self.lock = Lock()
        self.counts = {}
        self.minute = -1

    def check(self, key, limit):
        with self.lock:
            minute = int(time.monotonic() / 60)
            if minute != self.minute:
                self.counts.clear()
                self.minute = minute
            self.counts[key] = self.counts.get(key, 0) + 1
            if self.counts[key] > limit:
                raise HTTPException(429, "Rate limit reached", headers={"Retry-After": "60"})


def session_user(request, conn):
    if request.app.state.demo:
        return {"username": "demo", "role": "admin", "id": 1}
    cookie = request.cookies.get("panoptic", "")
    if not cookie:
        return None
    row = conn.execute(
        """select u.id,u.username,u.role from users u join sessions s on u.id=s.user_id
        where s.hash=? and s.expires>? and u.disabled=0""",
        (digest(cookie), now()),
    ).fetchone()
    return dict(row) if row else None


session_auth = APIKeyCookie(name="panoptic", scheme_name="ConsoleSession", auto_error=False)
poll_auth = HTTPBearer(
    auto_error=False, scheme_name="PollingKey", description="Read-only Panoptic API key"
)


def access(scope, *roles):
    """Only explicitly scoped read routes permit SIEM access."""

    def authorize(
        request: Request,
        conn: sqlite3.Connection = Depends(db, scope="function"),
        _identity=Depends(poll_auth if scope and not roles else session_auth),
        _session=Depends(session_auth),
    ):
        auth = request.headers.get("authorization")
        if auth:
            if request.app.state.demo or not auth.startswith("Bearer "):
                raise HTTPException(401, "Invalid authorization")
            key = conn.execute(
                "select * from keys where hash=? and revoked=0", (digest(auth[7:]),)
            ).fetchone()
            if not key:
                raise HTTPException(401, "Invalid key")
            if (
                roles
                or not scope
                or request.method != "GET"
                or scope not in json.loads(key["scopes"])
            ):
                raise HTTPException(403, "Insufficient scope")
            request.app.state.limiter.check(("poll", key["id"]), 120)
            conn.execute("update keys set last_used=? where id=?", (now(), key["id"]))
            conn.commit()  # Release the writer before scanning a large dataset.
            return {"role": "siem", "username": "key:" + key["name"]}
        user = session_user(request, conn)
        if not user:
            raise HTTPException(401, "Sign in required")
        if roles and user["role"] not in roles:
            raise HTTPException(403, "Insufficient permissions")
        return user

    return authorize
