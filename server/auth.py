import json
import secrets
import sqlite3
from threading import BoundedSemaphore
from typing import Annotated, Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from .core import access, audit, db, digest, now, session_user

router = APIRouter(tags=["Access"])
DB = Annotated[sqlite3.Connection, Depends(db, scope="function")]
Admin = Annotated[dict, Depends(access("", "admin"))]
SignedIn = Annotated[dict, Depends(access(""))]
Username = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{1,63}$")]
Password = Annotated[str, Field(min_length=12, max_length=128)]
Role = Literal["admin", "engineer", "analyst", "viewer"]
Scope = Literal["events", "alerts", "endpoints", "audit", "rules", "policies", "health"]
hasher = PasswordHasher(parallelism=2)
hash_slots = BoundedSemaphore(3)
dummy = hasher.hash(secrets.token_urlsafe(32))


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Model):
    username: Username
    password: Password


class Setup(Login):
    token: str = Field(min_length=1, max_length=128)


class NewUser(Login):
    role: Role


class EditUser(Model):
    disabled: bool | None = None
    role: Role | None = None
    password: Password | None = None


class ChangePassword(Model):
    password: Password
    new_password: Password


class Key(Model):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[Scope] = Field(min_length=1, max_length=7)


def production(request):
    if request.app.state.demo:
        raise HTTPException(403, "Credentials are disabled in demo mode")


def verify(stored, password):
    try:
        with hash_slots:
            return hasher.verify(stored, password)
    except VerificationError:
        return False


def info(request, conn, user):
    state = request.app.state
    return dict(
        user=user,
        setup=not conn.execute("select 1 from users limit 1").fetchone(),
        demo=state.demo,
        origin=state.origin or str(request.base_url).rstrip("/"),
        retention_days=state.retention,
        raw_days=state.raw,
    )


@router.get("/session")
def session(request: Request, conn: DB):
    return info(request, conn, session_user(request, conn))


def issue(request, response, conn, user):
    token = secrets.token_urlsafe(32)
    conn.execute("insert into sessions values(?,?,?)", (digest(token), user["id"], now(-1 / 3)))
    response.set_cookie(
        "panoptic",
        token,
        max_age=28800,
        httponly=True,
        samesite="strict",
        secure=bool(request.app.state.origin) or request.url.scheme == "https",
    )
    return info(request, conn, user)


def throttle(request):
    production(request)
    request.app.state.limiter.check("login", 30)


@router.post("/setup")
def setup(body: Setup, request: Request, response: Response, conn: DB):
    throttle(request)
    path = request.app.state.token
    conn.execute("begin immediate")
    if conn.execute("select 1 from users").fetchone():
        raise HTTPException(409, "Already configured")
    if not secrets.compare_digest(body.token.encode(), path.read_bytes().strip()):
        raise HTTPException(403, "Invalid setup token")
    uid = conn.execute(
        "insert into users(username,password,role) values(?,?,'admin')",
        (body.username, hasher.hash(body.password)),
    ).lastrowid
    user = dict(id=uid, username=body.username, role="admin")
    audit(conn, user, "setup")
    result = issue(request, response, conn, user)
    conn.commit()
    path.unlink(missing_ok=True)
    return result


@router.post("/login")
def login(body: Login, request: Request, response: Response, conn: DB):
    throttle(request)
    row = conn.execute(
        "select * from users where username=? and disabled=0", (body.username,)
    ).fetchone()
    valid = verify(row["password"] if row else dummy, body.password)
    if not valid or not row:
        audit(conn, {"username": body.username}, "login.failed")
        conn.commit()
        raise HTTPException(401, "Invalid credentials")
    conn.execute("begin immediate")
    current = conn.execute(
        "select id,username,role from users where id=? and password=? and disabled=0",
        (row["id"], row["password"]),
    ).fetchone()
    if not current:
        raise HTTPException(401, "Sign in again")
    user = dict(current)
    audit(conn, user, "login")
    return issue(request, response, conn, user)


@router.post("/logout")
def logout(request: Request, response: Response, conn: DB):
    user = session_user(request, conn)
    if user:
        audit(conn, user, "logout")
    conn.execute(
        "delete from sessions where hash=?", (digest(request.cookies.get("panoptic", "")),)
    )
    response.delete_cookie("panoptic")
    return info(request, conn, None)


@router.post("/password")
def change(body: ChangePassword, request: Request, response: Response, conn: DB, user: SignedIn):
    throttle(request)
    old = conn.execute("select password from users where id=?", (user["id"],)).fetchone()[0]
    if not verify(old, body.password):
        raise HTTPException(400, "Incorrect password")
    if not conn.execute(
        "update users set password=? where id=? and password=?",
        (hasher.hash(body.new_password), user["id"], old),
    ).rowcount:
        raise HTTPException(409, "Sign in again")
    conn.execute("delete from sessions where user_id=?", (user["id"],))
    audit(conn, user, "password.changed")
    return issue(request, response, conn, user)


@router.get("/users")
def users(conn: DB, user: SignedIn):
    return {
        "items": [
            dict(r, disabled=bool(r["disabled"]))
            for r in conn.execute("select id,username,role,disabled from users order by username")
        ]
    }


@router.post("/users")
def create_user(body: NewUser, request: Request, conn: DB, user: Admin):
    production(request)
    uid = conn.execute(
        "insert into users(username,password,role) values(?,?,?)",
        (body.username, hasher.hash(body.password), body.role),
    ).lastrowid
    audit(conn, user, "user.created", body.username + " " + body.role)
    return {"id": uid}


@router.patch("/users/{uid}")
def edit_user(uid: int, body: EditUser, request: Request, conn: DB, user: Admin):
    production(request)
    if uid == user["id"]:
        raise HTTPException(400, "Use your password settings. Self-demotion is disabled.")
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(422, "No changes")
    if body.password:
        changes["password"] = hasher.hash(body.password)
    for field, value in changes.items():
        if not conn.execute(f"update users set {field}=? where id=?", (value, uid)).rowcount:
            raise HTTPException(404, "Unknown user")
    conn.execute("delete from sessions where user_id=?", (uid,))
    audit(conn, user, "user.updated", f"{uid} " + ",".join(changes))
    return {"id": uid}


@router.get("/keys")
def list_keys(conn: DB, user: Admin):
    return {
        "items": [
            dict(r, scopes=json.loads(r["scopes"]), revoked=bool(r["revoked"]))
            for r in conn.execute(
                "select id,name,scopes,created,last_used,revoked from keys order by id desc"
            )
        ]
    }


@router.post("/keys")
def make_key(body: Key, request: Request, conn: DB, user: Admin):
    production(request)
    token = "pk_" + secrets.token_urlsafe(32)
    kid = conn.execute(
        "insert into keys(name,hash,scopes,created) values(?,?,?,?)",
        (body.name, digest(token), json.dumps(body.scopes), now()),
    ).lastrowid
    audit(conn, user, "key.created", f"{kid} {body.name} {','.join(body.scopes)}")
    return {"id": kid, "token": token}


@router.post("/keys/{kid}/revoke")
def revoke(kid: int, request: Request, conn: DB, user: Admin):
    production(request)
    if not conn.execute("update keys set revoked=1 where id=? and revoked=0", (kid,)).rowcount:
        raise HTTPException(404, "No active key")
    audit(conn, user, "key.revoked", kid)
    return {"id": kid}
