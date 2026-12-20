"""Time-limited analyst workspaces over retained evidence from one enrollment."""

from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, StrictBool, StringConstraints

from .auth import DB, Model
from .core import audit, now
from .live import Activity
from .records import Analyst

router = APIRouter(prefix="/investigations", tags=["Investigation sessions"])
Id = Annotated[int, Field(gt=0, lt=2**63)]
Status = Literal["active", "expired", "closed"]


def migrate(conn):
    conn.execute("""create table if not exists investigations(
        id integer primary key autoincrement, owner_id integer not null references users(id),
        endpoint_id integer not null references endpoints(id), reason text not null,
        started text not null, expires text not null, closed text)""")
    conn.execute("""create index if not exists investigation_owner
        on investigations(owner_id,closed,expires)""")
    conn.execute("""create table if not exists investigation_entries(
        id integer primary key autoincrement,
        investigation_id integer not null references investigations(id) on delete cascade,
        timestamp text not null, actor text not null, action text not null, detail text not null)""")
    conn.execute("""create index if not exists entry_session
        on investigation_entries(investigation_id,id)""")
    conn.execute("""create table if not exists investigation_pins(
        investigation_id integer not null references investigations(id) on delete cascade,
        event_id integer not null references events(id) on delete cascade,
        pinned_at text not null, primary key(investigation_id,event_id))""")
    conn.execute("create index if not exists pin_event on investigation_pins(event_id)")
    conn.execute("""create index if not exists endpoint_receipts
        on events(endpoint_id,received,id)""")


class Start(Model):
    endpoint_id: Id
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=240)]
    minutes: Literal[15, 30, 60] = 30
    event_id: Id | None = None


class Review(Model):
    view: Literal["recent", "alerts", "process", "network", "file", "registry"]
    minutes: Literal[15, 60, 1440, 10080] = 1440
    process: str = Field("", max_length=512)


class Note(Model):
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class Selection(Model):
    event_id: Id
    pinned: StrictBool


class Summary(BaseModel):
    id: int
    endpoint_id: int
    hostname: str
    owner: str
    reason: str
    started: str
    expires: str
    closed: str | None
    state: Status
    pin_count: int


class Page(BaseModel):
    items: list[Summary]
    total: int
    checked: str


class Entry(BaseModel):
    id: int
    timestamp: str
    actor: str
    action: str
    detail: str


class Pin(Activity):
    pinned_at: str


class Host(BaseModel):
    mode: str
    version: str
    last_seen: str | None
    last_failure: str | None
    heartbeat: str | None


class Detail(Summary):
    checked: str
    host: Host
    pins: list[Pin]
    history: list[Entry]


class Results(BaseModel):
    items: list[Activity]
    more: bool
    checked: str
    history: list[Entry]


BASE = """select i.*,h.hostname,u.username owner,
    case when i.closed is not null then 'closed' when i.expires<=:checked then 'expired'
    else 'active' end state,
    (select count(*) from investigation_pins p where p.investigation_id=i.id) pin_count
    from investigations i join users u on u.id=i.owner_id join endpoints h on h.id=i.endpoint_id
    where (:admin or i.owner_id=:uid)"""
FIELDS = """e.id,e.endpoint_id,h.hostname,e.received,e.timestamp,e.category,e.name,
    e.severity,e.process,e.pid,e.parent,e.ppid,e.username,e.technique"""
EVENTS = " from events e join endpoints h on h.id=e.endpoint_id "


def scope(user):
    return {"checked": now(), "admin": user["role"] == "admin", "uid": user["id"]}


def lookup(conn, user, iid, *, active=False, owner=False):
    row = conn.execute(BASE + " and i.id=:id", {**scope(user), "id": iid}).fetchone()
    if not row:
        raise HTTPException(404, "Investigation unavailable")
    if owner and row["owner_id"] != user["id"]:
        raise HTTPException(403, "Only the session owner can do that")
    if active and row["state"] != "active":
        raise HTTPException(409, "This session has ended. Start a new investigation.")
    return row


def history(conn, iid):
    return [
        Entry(**row)
        for row in conn.execute(
            """select id,timestamp,actor,action,detail from investigation_entries
        where investigation_id=? order by id""",
            (iid,),
        )
    ]


def detail(conn, user, iid):
    row = lookup(conn, user, iid)
    host = conn.execute(
        """select mode,version,last_seen,last_failure,heartbeat from endpoints h
        left join deployments d on d.endpoint_id=h.id where h.id=?""",
        (row["endpoint_id"],),
    ).fetchone()
    pins = conn.execute(
        f"""select {FIELDS},p.pinned_at {EVENTS} join investigation_pins p on e.id=p.event_id
        where p.investigation_id=? and e.endpoint_id=? order by p.pinned_at,e.id""",
        (iid, row["endpoint_id"]),
    )
    return Detail(
        **row,
        checked=now(),
        host=Host(**host),
        pins=[Pin(**pin) for pin in pins],
        history=history(conn, iid),
    )


def record(conn, user, row, action, text, event_id=None):
    iid = row["id"]
    if action not in ("start", "close"):
        count = conn.execute(
            """select count(*) from investigation_entries
            where investigation_id=? and action!='start'""",
            (iid,),
        ).fetchone()[0]
        if count >= 200:
            raise HTTPException(409, "Session limit reached. End it and start a new investigation.")
    conn.execute(
        """insert into investigation_entries(investigation_id,timestamp,actor,action,detail)
        values(?,?,?,?,?)""",
        (iid, now(), user["username"], action, text),
    )
    # The global audit feed may also be available to scoped collectors.
    verb = {"start": "started", "close": "closed"}.get(action, action)
    reference = f"Session {iid} · endpoint {row['endpoint_id']}"
    if event_id:
        reference += f" · event {event_id}"
    audit(conn, user, "investigation." + verb, reference)


def select_pin(conn, user, row, event_id, pinned):
    if not conn.execute(
        "select 1 from events where id=? and endpoint_id=?", (event_id, row["endpoint_id"])
    ).fetchone():
        raise HTTPException(404, "Record unavailable on this endpoint")
    key = (row["id"], event_id)
    if pinned:
        changed = conn.execute(
            "insert or ignore into investigation_pins values(?,?,?)", (*key, now())
        ).rowcount
        if changed and row["pin_count"] >= 50:
            raise HTTPException(409, "Remove a pin before adding more than 50 records")
    else:
        changed = conn.execute(
            "delete from investigation_pins where investigation_id=? and event_id=?", key
        ).rowcount
    if changed:
        record(conn, user, row, "pin" if pinned else "unpin", f"Record #{event_id}", event_id)


@router.get("")
def sessions(
    conn: DB,
    user: Analyst,
    state: Status | None = None,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0, lt=2**63),
) -> Page:
    conn.execute("begin")
    args = {**scope(user), "state": state, "limit": limit, "offset": offset}
    source = f" from ({BASE}) where (:state is null or state=:state)"
    total = conn.execute("select count(*)" + source, args).fetchone()[0]
    rows = conn.execute("select *" + source + " order by id desc limit :limit offset :offset", args)
    return Page(items=[Summary(**r) for r in rows], total=total, checked=args["checked"])


@router.post("")
def start(body: Start, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin immediate")
    if not conn.execute("select 1 from endpoints where id=?", (body.endpoint_id,)).fetchone():
        raise HTTPException(404, "Unknown endpoint")
    stamp = now()
    if (
        conn.execute(
            """select count(*) from investigations
            where owner_id=? and closed is null and expires>?""",
            (user["id"], stamp),
        ).fetchone()[0]
        >= 5
    ):
        raise HTTPException(409, "End an active session before starting more than five")
    iid = conn.execute(
        """insert into investigations(owner_id,endpoint_id,reason,started,expires)
        values(?,?,?,?,?)""",
        (user["id"], body.endpoint_id, body.reason, stamp, now(-body.minutes / 1440)),
    ).lastrowid
    row = lookup(conn, user, iid)
    record(conn, user, row, "start", f"Session opened for {body.minutes} minutes")
    if body.event_id:
        select_pin(conn, user, row, body.event_id, True)
    return detail(conn, user, iid)


@router.get("/{iid}")
def read(iid: Id, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin")
    return detail(conn, user, iid)


@router.post("/{iid}/query")
def review(iid: Id, body: Review, conn: DB, user: Analyst) -> Results:
    conn.execute("begin immediate")
    row = lookup(conn, user, iid, active=True, owner=True)
    checked = now()
    where = ["e.endpoint_id=?", "e.received between ? and ?"]
    args = [row["endpoint_id"], now(body.minutes / 1440), checked]
    if body.view != "recent":
        where.append("e.category=?")
        args.append("alert" if body.view == "alerts" else body.view)
    if body.process:
        where.append("e.process=? collate nocase")
        args.append(body.process)
    rows = conn.execute(
        f"select {FIELDS} {EVENTS} where "
        + " and ".join(where)
        + " order by e.received desc,e.id desc limit 51",
        args,
    ).fetchall()
    description = f"{body.view} · {body.minutes} min"
    if body.process:
        description += f" · process {body.process!r}"
    description += f" · {len(rows) if len(rows) <= 50 else '50+'} records"
    record(conn, user, row, "query", description)
    return Results(
        items=[Activity(**r) for r in rows[:50]],
        more=len(rows) > 50,
        checked=checked,
        history=history(conn, iid),
    )


@router.post("/{iid}/notes")
def note(iid: Id, body: Note, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin immediate")
    row = lookup(conn, user, iid, active=True, owner=True)
    record(conn, user, row, "note", body.body)
    return detail(conn, user, iid)


@router.post("/{iid}/pins")
def pin(iid: Id, body: Selection, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin immediate")
    row = lookup(conn, user, iid, active=True, owner=True)
    select_pin(conn, user, row, body.event_id, body.pinned)
    return detail(conn, user, iid)


@router.post("/{iid}/close")
def close(iid: Id, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin immediate")
    row = lookup(conn, user, iid, active=True)
    conn.execute("update investigations set closed=? where id=?", (now(), iid))
    record(conn, user, row, "close", "Session ended")
    return detail(conn, user, iid)


@router.post("/{iid}/export")
def export(iid: Id, conn: DB, user: Analyst) -> Detail:
    conn.execute("begin immediate")
    result = detail(conn, user, iid)
    audit(conn, user, "investigation.export", f"Session {iid} · endpoint {result.endpoint_id}")
    return result
