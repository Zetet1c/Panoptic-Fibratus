"""Atomic ingestion of native Fibratus HTTP batches."""

import base64
import binascii
import gzip
import io
import json
import zlib
from threading import BoundedSemaphore
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from .auth import DB
from .core import digest, now
from .fibratus import normalize
from .schemas import IngestResult

router = APIRouter(tags=["Ingestion"])
MAX_BATCH = 8 * 1024 * 1024
slots = BoundedSemaphore(4)


def source_token(auth):
    if auth.startswith("Bearer "):
        return auth[7:]
    if auth.startswith("Basic "):
        try:
            value = base64.b64decode(auth[6:], validate=True).decode("ascii")
            if value.startswith("panoptic:"):
                return value[9:]
        except (binascii.Error, UnicodeError):
            pass
    return ""


async def batch_body(request: Request):
    return await request.body()


def decode(data, encoding):
    if encoding == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            data = stream.read(MAX_BATCH + 1)
    elif encoding not in ("", "identity"):
        raise HTTPException(415, "Use gzip or identity")
    if len(data) > MAX_BATCH:
        raise HTTPException(413, "Expanded batch too large")
    return normalize(json.loads(data.decode("utf-8")))


def failure(conn, eid, code, message):
    stamp = now()
    conn.execute("update endpoints set last_failure=? where id=?", (stamp, eid))
    conn.execute(
        "insert into failures(endpoint_id,timestamp,reason) values(?,?,?)", (eid, stamp, message)
    )
    conn.commit()
    raise HTTPException(code, message)


@router.post(
    "/ingest",
    response_model=IngestResult,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "array",
                        "items": {"type": "object"},
                        "minItems": 1,
                        "maxItems": 1000,
                    }
                }
            },
        }
    },
)
def ingest(request: Request, conn: DB, data: Annotated[bytes, Depends(batch_body)]):
    state = request.app.state
    if state.demo:
        raise HTTPException(403, "Demo does not accept ingestion")
    token = source_token(request.headers.get("authorization", ""))
    row = conn.execute(
        "select id,hostname,mode from endpoints where token_hash=?", (digest(token),)
    ).fetchone()
    if not row:
        state.limiter.check("invalid-source", 120)
        raise HTTPException(401, "Invalid sensor credential")
    eid = row["id"]
    state.limiter.check(("ingest", eid), 600)
    if not slots.acquire(blocking=False):
        raise HTTPException(503, "Ingestion busy", headers={"Retry-After": "2"})
    try:
        try:
            events = decode(data, request.headers.get("content-encoding", "").lower())
        except HTTPException as exc:
            failure(conn, eid, exc.status_code, exc.detail)
        except (OSError, EOFError, zlib.error, ValueError, RecursionError):
            failure(conn, eid, 422, "Invalid Fibratus JSON batch or compression")
        if any(e["hostname"].lower() != row["hostname"].lower() for e in events):
            failure(conn, eid, 403, "Event host does not match enrollment")
        if row["mode"] == "detections" and any(e["category"] != "alert" for e in events):
            failure(conn, eid, 422, "Detection enrollment requires rule.name on every event")
        accepted = 0
        stamp = now()
        alerts = any(e["category"] == "alert" for e in events)
        raw = any(e["category"] != "alert" for e in events)
        records = []
        for e in events:
            original = json.dumps(
                e["raw"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            if len(original.encode()) > 128 * 1024:
                failure(conn, eid, 413, "Single event exceeds 128 KiB")
            records.append((e, original))
        for e, original in records:
            values = {
                **e,
                "raw": original,
                "endpoint_id": eid,
                "received": stamp,
                "fingerprint": digest(str(eid) + ":" + original),
            }
            accepted += conn.execute(
                """insert into events(endpoint_id,timestamp,received,category,name,severity,
                process,parent,command_line,username,tactic,technique,action,pid,ppid,raw,fingerprint)
                values(:endpoint_id,:timestamp,:received,:category,:name,:severity,:process,:parent,:command_line,
                :username,:tactic,:technique,:action,:pid,:ppid,:raw,:fingerprint)
                on conflict(fingerprint) do nothing""",
                values,
            ).rowcount
        if not conn.execute(
            """update endpoints set first_seen=coalesce(first_seen,?), last_seen=?,
            last_alert=case when ? then ? else last_alert end,last_event=case when ? then ? else last_event end
            where id=? and token_hash=?""",
            (stamp, stamp, alerts, stamp, raw, stamp, eid, digest(token)),
        ).rowcount:
            raise HTTPException(401, "Credential changed")
        conn.commit()
        return {"accepted": accepted, "duplicates": len(events) - accepted, "schema": 1}
    finally:
        slots.release()
