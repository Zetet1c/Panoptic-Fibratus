"""Shared filters and stable ingestion-order polling for investigations."""

import json
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field

from . import schemas
from .auth import DB, Model, SignedIn
from .core import access, audit, now

router = APIRouter(tags=["Investigation"])
Ids = Annotated[list[Annotated[int, Field(gt=0, lt=2**63)]], Field(min_length=1, max_length=500)]
Tags = Annotated[list[Annotated[str, Field(max_length=60)]], Field(max_length=30)]
Analyst = Annotated[dict, Depends(access("", "admin", "analyst"))]


def utc(value):
    try:
        dt = datetime.fromisoformat(value)
        if not dt.tzinfo:
            raise ValueError
        return dt.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise HTTPException(422, "Use ISO timestamps including timezone") from None


class Page:
    def __init__(
        self,
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0, lt=2**63),
        cursor: int | None = Query(None, ge=0, lt=2**63),
        q: str = Query("", max_length=256),
        since: str = "",
        until: str = "",
        sort: str = "id",
        order: Literal["asc", "desc"] = "desc",
    ):
        self.limit = limit
        self.offset = offset
        self.cursor = cursor
        self.q = q
        self.since = utc(since) if since else None
        self.until = utc(until) if until else None
        self.sort = sort
        self.order = order

    def run(self, conn, sql, columns, search, filters, stamp="timestamp", decode=dict):
        where = []
        args = []

        def add(clause, value):
            where.append(clause)
            args.append(value)

        if self.cursor is not None:
            add("id>?", self.cursor)
        if self.since:
            add(stamp + ">=?", self.since)
        if self.until:
            add(stamp + "<=?", self.until)
        if self.q:
            where.append(
                "(" + " or ".join(f"instr(lower({col}),lower(?))>0" for col in search.split()) + ")"
            )
            args.extend([self.q] * len(search.split()))
        for field, val in filters.items():
            if val is not None and val != "":
                add(field + "=?", val)
        query = f" from ({sql})"
        if where:
            query += " where " + " and ".join(where)
        if self.sort not in ["id", *columns.split()]:
            raise HTTPException(422, "Unsupported sort field")
        order = "id asc" if self.cursor is not None else f"{self.sort} {self.order},id {self.order}"
        total = conn.execute("select count(*)" + query, args).fetchone()[0]
        rows = conn.execute(
            "select *" + query + f" order by {order} limit ? offset ?",
            [*args, self.limit, 0 if self.cursor is not None else self.offset],
        )
        items = [decode(row) for row in rows]
        return {
            "items": items,
            "total": total,
            "next_cursor": items[-1]["id"] if items else self.cursor,
        }


Paging = Annotated[Page, Depends()]


def event(row):
    data = dict(row)
    data.pop("fingerprint", None)
    data["tags"] = json.loads(data["tags"])
    data["raw"] = json.loads(data["raw"])
    return data


EVENTS = "select e.*,h.hostname from events e join endpoints h on h.id=e.endpoint_id"


class Filters:
    def __init__(
        self,
        endpoint_id: int | None = None,
        severity: str = "",
        status: str = "",
        category: str = "",
        process: str = "",
        technique: str = "",
        tactic: str = "",
        name: str = "",
        assignee: str = "",
    ):
        self.fields = locals().copy()
        self.fields.pop("self")


def records(conn, page, filters, alerts):
    return page.run(
        conn,
        EVENTS
        if alerts is None
        else EVENTS + (" where category='alert'" if alerts else " where category<>'alert'"),
        "timestamp received hostname name category severity status assignee process username technique tactic",
        "hostname name process parent username command_line tactic technique tags raw assignee",
        filters.fields,
        decode=event,
    )


@router.get("/telemetry", response_model=schemas.Result[schemas.Event])
def telemetry(conn: DB, page: Paging, filters: Annotated[Filters, Depends()], user: SignedIn):
    return records(conn, page, filters, None)


@router.get("/alerts", response_model=schemas.Result[schemas.Event])
def alerts(
    conn: DB,
    page: Paging,
    filters: Annotated[Filters, Depends()],
    user: Annotated[dict, Depends(access("alerts"))],
):
    return records(conn, page, filters, True)


@router.get("/events", response_model=schemas.Result[schemas.Event])
def events(
    conn: DB,
    page: Paging,
    filters: Annotated[Filters, Depends()],
    user: Annotated[dict, Depends(access("events"))],
):
    return records(conn, page, filters, False)


@router.get("/events/{eid}")
def detail(eid: int, conn: DB, user: SignedIn):
    row = conn.execute(EVENTS + " where e.id=?", (eid,)).fetchone()
    if not row:
        raise HTTPException(404, "Record unavailable")
    data = event(row)
    data["comments"] = [
        dict(c)
        for c in conn.execute(
            "select username,timestamp,body from comments where event_id=? order by id", (eid,)
        )
    ]
    return data


class Triage(Model):
    ids: Ids
    status: (
        Literal[
            "New",
            "In progress",
            "Investigating",
            "Resolved",
            "True positive",
            "Benign positive",
            "False positive",
        ]
        | None
    ) = None
    assignee: str | None = Field(None, max_length=64)
    tags: Tags | None = None


def bulk(conn, user, body, table):
    fields = body.model_dump(exclude_unset=True, exclude={"ids"})
    if not fields or any(
        v is None and k not in ("group_id", "policy_id") for k, v in fields.items()
    ):
        raise HTTPException(422, "Specify changes")
    if "tags" in fields:
        fields["tags"] = json.dumps(fields["tags"])
    sets = ",".join(k + "=?" for k in fields)
    ids = set(body.ids)
    guard = " and category='alert'" if table == "events" else ""
    count = conn.execute(
        f"update {table} set {sets} where id in ({','.join('?' for _ in ids)})" + guard,
        [*fields.values(), *ids],
    ).rowcount
    if count != len(ids):
        raise HTTPException(404, "Some records are unavailable")
    audit(conn, user, table + ".updated", f"{','.join(fields)} on {sorted(ids)}")
    return {"updated": count}


@router.patch("/alerts")
def triage(body: Triage, conn: DB, user: Analyst):
    if (
        body.assignee
        and not conn.execute(
            "select 1 from users where username=? and disabled=0", (body.assignee,)
        ).fetchone()
    ):
        raise HTTPException(422, "Unknown assignee")
    return bulk(conn, user, body, "events")


class Note(Model):
    body: str = Field(min_length=1, max_length=8000)


@router.post("/events/{eid}/comments")
def comment(eid: int, body: Note, conn: DB, user: Analyst):
    if not body.body.strip():
        raise HTTPException(422, "Empty comment")
    cid = conn.execute(
        "insert into comments(event_id,username,timestamp,body) values(?,?,?,?)",
        (eid, user["username"], now(), body.body),
    ).lastrowid
    audit(conn, user, "comment.added", eid)
    return {"id": cid}


@router.get("/audit", response_model=schemas.Result[schemas.Audit])
def audit_list(conn: DB, page: Paging, user: Annotated[dict, Depends(access("audit"))]):
    if user["role"] not in ("siem", "admin"):
        raise HTTPException(403, "Administrator access required")
    return page.run(
        conn, "select * from audit", "timestamp username action", "username action detail", {}
    )
