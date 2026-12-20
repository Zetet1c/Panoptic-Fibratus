from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from . import schemas
from .auth import DB, SignedIn
from .core import VERSION, access, now
from .inventory import inventory
from .records import EVENTS, event, utc

router = APIRouter(tags=["Overview"])


@router.get("/health", response_model=schemas.Health)
def health(conn: DB):
    conn.execute("select id from users limit 1")
    return {"status": "ok", "version": VERSION}


@router.get("/system", response_model=schemas.System)
def system(request: Request, conn: DB, user: Annotated[dict, Depends(access("health"))]):
    if user["role"] not in ("admin", "siem"):
        raise HTTPException(403, "Administrator access required")
    state = request.app.state
    return {
        **dict(
            conn.execute("""select count(*) filter(where category='alert') alerts,
        count(*) filter(where category<>'alert') events,max(received) last_ingest,
        (select max(last_used) from keys) last_poll,(select count(*) from failures) failures
        from events""").fetchone()
        ),
        "database_bytes": sum(p.stat().st_size for p in state.data.glob(state.path.name + "*")),
        "retention_days": state.retention,
        "raw_days": state.raw,
        "version": VERSION,
    }


@router.get("/dashboard")
def dashboard(conn: DB, user: SignedIn, since: str = "", until: str = ""):
    start, end = utc(since) if since else now(1), utc(until) if until else now()
    dt = datetime.fromisoformat(start)
    seconds = (datetime.fromisoformat(end) - dt).total_seconds()
    if seconds <= 0:
        raise HTTPException(422, "End must follow start")
    params = (start, end)
    stats = dict(
        conn.execute(f"""select count(*) endpoints,count(*) filter(where activity='active') active,
        count(*) filter(where health='Running') running,count(*) filter(where health='Stale') stale,count(*) filter(where health='Unknown') unknown,
        count(*) filter(where health='Degraded') degraded from ({inventory()})""").fetchone()
    )
    stats.update(
        conn.execute(
            """select count(*) filter(where category='alert') alerts,
        count(*) filter(where category<>'alert') events,count(*) filter(where severity='critical' and category='alert') critical,
        count(*) filter(where severity='high' and category='alert') high
        from events where timestamp between ? and ?""",
            params,
        ).fetchone()
    )
    stats["failures"] = conn.execute(
        "select count(*) from failures where timestamp between ? and ?", params
    ).fetchone()[0]
    where = " where e.timestamp between ? and ? and e.category='alert' "
    stats["recent"] = [
        event(r)
        for r in conn.execute(
            EVENTS + where + "order by e.timestamp desc,e.id desc limit 10", params
        )
    ]
    for key, field in (
        ("hosts", "h.hostname"),
        ("rules", "e.name"),
        ("severity", "e.severity"),
        ("tactics", "e.tactic"),
    ):
        extra = ",h.id id" if key == "hosts" else ""
        stats[key] = [
            dict(r)
            for r in conn.execute(
                f"select {field} name,count(*) count {extra} from events e join endpoints h on h.id=e.endpoint_id"
                + where
                + f" and {field}<>'' group by {field} order by count desc,name limit 10",
                params,
            )
        ]
    trend = [
        {
            "timestamp": (dt + timedelta(seconds=i * seconds / 24))
            .isoformat()
            .replace("+00:00", "Z"),
            "events": 0,
            "alerts": 0,
        }
        for i in range(24)
    ]
    for r in conn.execute(
        """select max(0,min(23,cast((julianday(timestamp)-julianday(?))*86400*24/? as integer))) bucket,
        count(*) filter(where category='alert') alerts,count(*) filter(where category<>'alert') events
        from events where timestamp between ? and ? group by bucket""",
        (start, seconds, *params),
    ):
        trend[r["bucket"]].update(alerts=r["alerts"], events=r["events"])
    stats["trend"] = trend
    return stats
