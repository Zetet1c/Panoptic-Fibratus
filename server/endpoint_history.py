"""Read-only device milestones and retained changes, using server timestamps."""

import json
from typing import Literal

from fastapi import APIRouter, HTTPException

from .auth import DB, Model, SignedIn
from .endpoint_rules import STOCK

router = APIRouter(tags=["Inventory"])
LIMIT = 50


class Entry(Model):
    timestamp: str
    kind: Literal[
        "endpoint", "enrollment", "check-in", "ingest", "failure", "deployment", "policy", "rule"
    ]
    title: str
    detail: str


class History(Model):
    items: list[Entry]


def admin_changes(conn, eid, add):
    # Bulk updates record "fields on [1, 2, ...]". Match whole IDs only, even
    # if the audit record ends midway through a number at the storage limit.
    # Group membership at the time of a group edit is not recorded.
    rows = conn.execute(
        """select timestamp,action,username,detail from audit where
        (action='endpoint.rotated' and detail=?) or
        (action='rules.scoped' and detail like ?) or
        (action='endpoints.updated' and
         instr(replace(replace(detail,'[',', '),']',','),?)>0)
        order by timestamp desc,id desc limit ?""",
        (str(eid), f"host {eid} · %", f", {eid},", LIMIT),
    )
    for stamp, action, actor, detail in rows:
        if action == "endpoint.rotated":
            add(stamp, "endpoint", "Endpoint credential rotated", actor)
        elif action == "endpoints.updated":
            fields = detail.partition(" on [")[0].split(",")
            labels = {"group_id": "group", "policy_id": "policy", "notes": "notes", "tags": "tags"}
            changed = [labels[key] for key in fields if key in labels]
            if changed:
                kind = "policy" if "policy_id" in fields else "endpoint"
                add(stamp, kind, "Endpoint updated", f"{actor} · {', '.join(changed)}")
        else:
            # Host overrides represent decisions, never evidence of execution.
            parts = detail.split(" · ")
            if len(parts) != 4:
                continue
            _, uid, version, enabled = parts
            titles = {
                "True": "Rule override enabled",
                "False": "Rule override disabled",
                "None": "Rule override removed",
            }
            if enabled not in titles:
                continue
            name = STOCK.get(uid, {}).get("name", uid)
            if version != "vNone":
                revision = conn.execute(
                    """select r.document from rules h join revisions r
                    on r.kind='rules' and r.item_id=h.id where h.uid=? and r.version=?""",
                    (uid, version[1:]),
                ).fetchone()
                if revision:
                    name = json.loads(revision["document"])["name"]
                name += " " + version
            add(stamp, "rule", titles[enabled], f"{actor} · {name}")


@router.get("/endpoints/{eid}/history")
def history(eid: int, conn: DB, user: SignedIn) -> History:
    """Latest 50 milestones. Only administrators can see audit-derived changes."""
    conn.execute("begin")
    row = conn.execute(
        """select h.created,h.first_seen,h.last_seen,h.last_alert,h.last_event,
        e.registered,e.reported,e.status,e.error,s.checked,s.service,s.managed,s.error check_error
        from endpoints h left join enrollments e on e.endpoint_id=h.id
        left join sensor_reports s on s.endpoint_id=h.id where h.id=?""",
        (eid,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "Unknown endpoint")
    entries = []

    def add(stamp, kind, title, detail=""):
        if stamp:
            entries.append(Entry(timestamp=stamp, kind=kind, title=title, detail=detail))

    add(row["created"], "endpoint", "Endpoint created")
    add(row["registered"], "enrollment", "Sensor registered")
    if row["reported"]:
        add(row["reported"], "enrollment", "Setup " + row["status"], row["error"])
    if row["checked"]:
        mode = "Managed" if row["managed"] else "Inventory only"
        detail = f"{mode} · Service {row['service']}"
        if row["check_error"]:
            detail += " · Check failed at " + row["check_error"]
        add(row["checked"], "check-in", "Latest sensor check-in", detail)

    # One batch can set several receipt times. No raw event timestamps are used.
    receipts = {}
    for column, label in (
        ("first_seen", "First batch"),
        ("last_seen", "Latest batch"),
        ("last_alert", "Latest alert"),
        ("last_event", "Latest raw event"),
    ):
        if row[column]:
            receipts.setdefault(row[column], []).append(label)
    for stamp, labels in receipts.items():
        add(stamp, "ingest", "Telemetry received", " · ".join(labels))

    for stamp, reason in conn.execute(
        """select timestamp,reason from failures where endpoint_id=?
        order by timestamp desc,id desc limit ?""",
        (eid, LIMIT),
    ):
        add(stamp, "failure", "Ingestion rejected", reason)

    for stamp, state, detail in conn.execute(
        """select timestamp,state,detail from deployment_history where endpoint_id=?
        order by timestamp desc,id desc limit ?""",
        (eid, LIMIT),
    ):
        if state == "requested":
            detail = detail.partition(" · ")[2]  # Omit the operator's name.
        add(stamp, "deployment", "Deployment " + state, detail)

    if user["role"] == "admin":
        admin_changes(conn, eid, add)
    entries.sort(key=lambda item: item.timestamp, reverse=True)
    return History(items=entries[:LIMIT])
