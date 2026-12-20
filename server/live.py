"""Bounded read-only investigation of records already committed to Panoptic."""

import os
import re
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .auth import DB, Model, SignedIn
from .core import audit, now
from .records import Analyst

router = APIRouter(tags=["Live investigation"])
SCAN = 5000


class Activity(BaseModel):
    id: int
    endpoint_id: int
    hostname: str
    received: str
    timestamp: str
    category: str
    name: str
    severity: str
    process: str
    pid: int | None
    parent: str
    ppid: int | None
    username: str
    technique: str


class Source(BaseModel):
    hostname: str
    mode: str
    last_seen: str | None
    last_failure: str | None


class Tail(BaseModel):
    items: list[Activity]
    next_cursor: int
    more: bool
    reset: bool
    scan_window: int
    checked: str
    source: Source | None
    destinations: list[str]


def destinations(request: Request) -> dict[str, str]:
    """Allow explicit operator paths only. Never splice endpoint data into URLs."""
    if request.app.state.demo:
        return {}
    links = {}
    for product, name in (
        ("Kibana", "PANOPTIC_KIBANA_URL"),
        ("Microsoft Defender", "PANOPTIC_DEFENDER_URL"),
    ):
        value = os.getenv(name, "")
        if len(value) > 512 or not re.fullmatch(
            r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9_.-]*)*", value
        ):
            continue
        url = urlsplit(value)
        try:
            if url.port == 0:
                continue
        except ValueError:
            continue
        if not url.hostname or any(
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in url.hostname.split(".")
        ):
            continue
        if any(segment in {".", ".."} for segment in url.path.split("/")):
            continue
        links[product] = value
    return links


@router.get("/live")
def live(
    request: Request,
    conn: DB,
    user: SignedIn,
    cursor: int | None = Query(None, ge=0, lt=2**63),
    endpoint_id: int | None = Query(None, ge=1, lt=2**63),
    category: str = Query("", max_length=32),
    process: str = Query("", max_length=512),
    limit: int = Query(100, ge=1, le=100),
) -> Tail:
    """Recent matching activity in ascending insertion order. Omit cursor to start at the tail."""
    # Bound work for rare filters. The high-water mark advances even over
    # nonmatches and pruned rows. One read snapshot prevents skipping concurrent inserts.
    conn.execute("begin")
    head = conn.execute(
        "select coalesce((select seq from sqlite_sequence where name='events'),0)"
    ).fetchone()[0]
    reset = cursor is not None and cursor > head
    initial = cursor is None or reset
    start = max(head - SCAN, 0) if initial else cursor
    end = min(start + SCAN, head)
    source = None
    where = ["e.id > ?", "e.id <= ?"]
    args = [start, end]
    if endpoint_id is not None:
        row = conn.execute(
            "select hostname,mode,last_seen,last_failure from endpoints where id=?", (endpoint_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Unknown endpoint")
        source = Source(**dict(row))
        where.append("e.endpoint_id=?")
        args.append(endpoint_id)
    if category:
        where.append("e.category=?")
        args.append(category.lower())
    if process:
        where.append("e.process=? collate nocase")
        args.append(process)
    order = "desc" if initial else "asc"
    rows = conn.execute(
        """select e.id,e.endpoint_id,h.hostname,e.received,e.timestamp,e.category,e.name,
        e.severity,e.process,e.pid,e.parent,e.ppid,e.username,e.technique
        from events e join endpoints h on e.endpoint_id=h.id where """
        + " and ".join(where)
        + f" order by e.id {order} limit ?",
        [*args, limit + 1],
    ).fetchall()
    items = [Activity(**dict(row)) for row in rows[:limit]]
    if initial:
        items.reverse()
    elif len(rows) > limit:
        end = items[-1].id
    return Tail(
        items=items,
        next_cursor=end,
        more=end < head,
        reset=reset,
        scan_window=SCAN,
        checked=now(),
        source=source,
        destinations=list(destinations(request)) if user["role"] in ("admin", "analyst") else [],
    )


class Handoff(Model):
    event_id: int = Field(ge=1, lt=2**63)
    product: str = Field(max_length=32)


class Context(BaseModel):
    product: str
    url: str
    event_id: int
    timestamp: str
    hostname: str
    process: str
    pid: int | None
    technique: str


@router.post("/live/handoff")
def handoff(body: Handoff, request: Request, conn: DB, user: Analyst) -> Context:
    """Prepare a local investigation reference. No data is pushed to the destination."""
    url = destinations(request).get(body.product)
    if not url:
        raise HTTPException(404, "Review destination is unavailable")
    row = conn.execute(
        """select e.id event_id,e.timestamp,h.hostname,e.process,e.pid,e.technique
        from events e join endpoints h on e.endpoint_id=h.id where e.id=?""",
        (body.event_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "Record unavailable")
    audit(conn, user, "handoff.prepared", f"{body.product} · event {body.event_id}")
    return Context(product=body.product, url=url, **dict(row))
