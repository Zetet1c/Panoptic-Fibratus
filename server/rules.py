"""Versioned, alert-only Fibratus rules. Managed sensors follow eligible policy publications."""

import io
import json
import re
import sqlite3
import uuid
import zipfile
from pathlib import Path
from typing import Annotated

import yaml
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from . import schemas
from .core import access, audit, db, now

router = APIRouter(tags=["Detection engineering"])
DB = Annotated[sqlite3.Connection, Depends(db, scope="function")]
ReadRules = Annotated[dict, Depends(access("rules"))]
ReadPolicies = Annotated[dict, Depends(access("policies"))]
WriteRules = Annotated[dict, Depends(access("rules", "admin", "engineer"))]
WritePolicies = Annotated[dict, Depends(access("policies", "admin", "engineer"))]
ATTACK = json.loads(Path(__file__).with_name("attack-16.1.json").read_text("utf8"))


def migrate(conn):
    for table in ("rules", "policies"):
        conn.execute(f"""CREATE TABLE IF NOT EXISTS {table}(
            id INTEGER PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
            uid TEXT NOT NULL UNIQUE, version INTEGER NOT NULL, published_version INTEGER
        )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS revisions(
        kind TEXT NOT NULL, item_id INTEGER NOT NULL, version INTEGER NOT NULL,
        published INTEGER NOT NULL, created TEXT NOT NULL, author TEXT NOT NULL,
        document TEXT NOT NULL, PRIMARY KEY(kind,item_id,version)
    )""")


class RuleLoader(yaml.SafeLoader):
    """Refuse ambiguous YAML before construction. No merges, tags or graph syntax."""

    def compose_node(self, parent, index):
        event = self.peek_event()
        if event.anchor or getattr(event, "tag", None):
            raise ValueError("Remove YAML anchors, aliases and tags.")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k) for k, _ in node.value]
        if any(not isinstance(k, str) for k in keys) or len(set(keys)) != len(keys):
            raise ValueError("Keys must be unique strings.")
        return super().construct_mapping(node, deep)


def require(condition, message):
    if not condition:
        raise HTTPException(422, message)


def validate_rule(source: str) -> dict:
    """A deliberately narrower subset of pkg/config/rules.schema.json at v3.1.1."""
    require(len(source) <= 32768, "Rule exceeds 32,768 characters.")
    try:
        rule = yaml.load(source, Loader=RuleLoader)
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError) as err:
        raise HTTPException(422, f"Invalid rule YAML. {str(err)[:300]}") from err
    require(isinstance(rule, dict), "Expected one YAML mapping.")
    require("action" not in rule, "Response actions are prohibited. Omit action entirely.")
    for key, minimum in {
        "id": 36,
        "version": 5,
        "name": 3,
        "condition": 3,
        "min-engine-version": 5,
    }.items():
        require(
            isinstance(rule.get(key), str) and len(rule[key].strip()) >= minimum,
            f"Missing or invalid {key}.",
        )
    require(len(rule["name"]) <= 160, "Name exceeds 160 characters.")
    require(
        re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", rule["id"]),
        "Expected a lowercase UUID in id.",
    )
    for field in ("version", "min-engine-version"):
        require(
            re.fullmatch(r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}", rule[field]),
            f"{field} needs three numeric components.",
        )
    require(
        tuple(map(int, rule["min-engine-version"].split("."))) <= (3, 1, 1),
        "Requires a newer engine than 3.1.1.",
    )
    for key, value in rule.items():
        if key in ("id", "version", "name", "condition", "min-engine-version"):
            continue
        if key in ("description", "notes", "output"):
            require(
                isinstance(value, str) and (key != "output" or len(value) >= 5), f"Invalid {key}."
            )
        elif key == "severity":
            require(
                value in ("critical", "high", "medium", "low"),
                "Severity must be critical, high, medium or low.",
            )
        elif key == "enabled":
            require(type(value) is bool, "Expected a boolean in enabled.")
        elif key == "labels":
            require(
                isinstance(value, dict) and all(isinstance(v, str) for v in value.values()),
                "Labels must be a mapping of strings.",
            )
        elif key in ("authors", "tags", "references"):
            require(
                isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value),
                f"{key} must contain nonempty strings.",
            )
        else:
            raise HTTPException(422, f"Unexpected rule property {key[:50]}.")
    # Fibratus executes Go templates after validation. Check decoded strings
    # too, since escaping a brace on import may yield a literal on re-export.
    require("{{" not in source and "{{" not in json.dumps(rule), "Go templates are prohibited.")
    try:
        json.dumps(rule, ensure_ascii=False).encode()
    except UnicodeError as err:
        raise HTTPException(422, "Invalid Unicode in YAML.") from err
    return rule


def revision(conn, kind, item_id, version=None):
    if version is None:
        head = conn.execute(f"SELECT version FROM {kind} WHERE id=?", (item_id,)).fetchone()
        if not head:
            raise HTTPException(404, "Item not found.")
        version = head["version"]
    row = conn.execute(
        "SELECT * FROM revisions WHERE kind=? AND item_id=? AND version=?", (kind, item_id, version)
    ).fetchone()
    if not row:
        raise HTTPException(404, "Revision not found.")
    return json.loads(row["document"])


def save(conn, kind, doc, publish, user, item_id=None, base_version=0):
    # kind is always a module constant. Compare-and-swap prevents stale editors
    # from replacing a colleague's work, including an intervening publication.
    v = base_version + 1
    try:
        if item_id is None:
            require(base_version == 0, "A new item starts at version zero.")
            item_id = conn.execute(
                f"INSERT INTO {kind}(name,uid,version,published_version) VALUES(?,?,1,?)",
                (doc["name"], doc.get("id", str(uuid.uuid4())), 1 if publish else None),
            ).lastrowid
        else:
            updated = conn.execute(
                f"""UPDATE {kind} SET version=?,
                name=CASE WHEN published_version IS NULL OR ? THEN ? ELSE name END,
                published_version=CASE WHEN ? THEN ? ELSE published_version END
                WHERE id=? AND version=? AND uid=coalesce(?,uid)""",
                (v, publish, doc["name"], publish, v, item_id, base_version, doc.get("id")),
            )
            if updated.rowcount != 1:
                raise HTTPException(409, "Item changed or its UUID differs. Reload before saving.")
    except sqlite3.IntegrityError as err:
        raise HTTPException(409, "This name or UUID is already in use.") from err
    conn.execute(
        "INSERT INTO revisions VALUES(?,?,?,?,?,?,?)",
        (kind, item_id, v, publish, now(), user["username"], json.dumps(doc)),
    )
    audit(conn, user, kind + (".publish" if publish else ".draft"), f"#{item_id} v{v}")
    return {"id": item_id, "version": v}


def seed_rule(conn, name, severity, tactic, technique, condition, description=""):
    tactics = ATTACK["tactics"]
    tac = next((k for k, v in tactics.items() if v == tactic), tactic)
    labels = {
        "severity": severity,
        "tactic.id": tac,
        "tactic.name": tactics[tac],
        "technique.id": technique.split(".")[0],
    }
    if "." in technique:
        labels["subtechnique.id"] = technique
    rule = {
        "id": str(uuid.uuid4()),
        "name": name,
        "severity": severity,
        "version": "1.0.0",
        "min-engine-version": "3.1.1",
        "condition": condition,
        "description": description,
        "labels": labels,
        "tags": ["demo"],
    }
    return save(conn, "rules", validate_rule(yaml.safe_dump(rule)), True, {"username": "demo"})[
        "id"
    ]


def seed_policy(conn, name, rule_ids, description=""):
    return save(
        conn,
        "policies",
        {"name": name, "description": description, "rules": {str(i): 1 for i in rule_ids}},
        True,
        {"username": "demo"},
    )["id"]


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_version: int = Field(default=0, ge=0, lt=2**31)
    publish: bool = False


class RuleEdit(Edit):
    source: str = Field(max_length=32768)


class PolicyEdit(Edit):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=3000)
    rules: dict[int, int] = Field(default_factory=dict, max_length=256)


def summary(doc):
    labels = doc.get("labels", {})
    return {
        "severity": doc.get("severity", ""),
        "enabled": doc.get("enabled", True),
        "tactic": labels.get("tactic.name", labels.get("tactic.id", "")),
        "technique": labels.get("subtechnique.id") or labels.get("technique.id", ""),
        "description": doc.get("description", ""),
        "tags": doc.get("tags", []),
    }


def catalog(conn, kind):
    result = []
    entries = conn.execute(
        f"""SELECT h.*,r.created,r.author,r.document,p.document as published
         FROM {kind} h JOIN revisions r ON r.kind=? AND r.item_id=h.id AND r.version=h.version
         LEFT JOIN revisions p ON p.kind=r.kind AND p.item_id=h.id AND p.version=h.published_version
         ORDER BY h.name""",
        (kind,),
    )
    for entry in entries:
        item = dict(entry)
        doc = json.loads(item.pop("document"))
        published = json.loads(item.pop("published") or "null")
        item.update(draft_name=doc["name"], description=doc.get("description", ""))
        if kind == "rules":
            item.update(summary(doc))
            item["approved"] = summary(published) if published else None
        else:
            item.update(rules=doc["rules"], approved=published and published["rules"])
        result.append(item)
    return {"items": result, "total": len(result), "next_cursor": None}


@router.get("/rules", response_model=schemas.Result[schemas.Rule])
def get_rules(conn: DB, user: ReadRules):
    return catalog(conn, "rules")


@router.get("/policies", response_model=schemas.Result[schemas.Policy])
def get_policies(conn: DB, user: ReadPolicies):
    return catalog(conn, "policies")


def history(conn, kind, item_id, version):
    doc = revision(conn, kind, item_id, version)
    rows = conn.execute(
        """SELECT version,published,created,author FROM revisions
                       WHERE kind=? AND item_id=? ORDER BY version DESC""",
        (kind, item_id),
    )
    return {
        "history": [dict(r) for r in rows],
        "source": yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
        "document": doc,
    }


@router.get("/rules/{item_id}")
def read_rule(conn: DB, user: ReadRules, item_id: int, version: int | None = None):
    return history(conn, "rules", item_id, version)


@router.get("/policies/{item_id}")
def read_policy(conn: DB, user: ReadPolicies, item_id: int, version: int | None = None):
    return history(conn, "policies", item_id, version)


@router.post("/rules/validate")
def check_rule(body: RuleEdit, user: WriteRules):
    return summary(validate_rule(body.source))


@router.post("/rules")
def create_rule(body: RuleEdit, conn: DB, user: WriteRules):
    return save(
        conn,
        "rules",
        validate_rule(body.source),
        body.publish,
        user,
        base_version=body.base_version,
    )


@router.put("/rules/{item_id}")
def edit_rule(item_id: int, body: RuleEdit, conn: DB, user: WriteRules):
    return save(
        conn, "rules", validate_rule(body.source), body.publish, user, item_id, body.base_version
    )


def update_policy(conn, body, user, item_id=None):
    name = body.name.strip()
    require(name, "Name is required.")
    require(not body.publish or body.rules, "Select a published rule.")
    for rule_id, v in body.rules.items():
        require(0 < rule_id < 2**63 and 0 < v < 2**31, "Invalid rule revision.")
        found = conn.execute(
            """SELECT 1 FROM revisions WHERE kind='rules'
                              AND item_id=? AND version=? AND published=1""",
            (rule_id, v),
        ).fetchone()
        require(found, f"Rule {rule_id} v{v} has not been published.")
    return save(
        conn,
        "policies",
        {"name": name, "description": body.description, "rules": body.rules},
        body.publish,
        user,
        item_id,
        body.base_version,
    )


@router.post("/policies")
def create_policy(body: PolicyEdit, conn: DB, user: WritePolicies):
    return update_policy(conn, body, user)


@router.put("/policies/{item_id}")
def edit_policy(item_id: int, body: PolicyEdit, conn: DB, user: WritePolicies):
    return update_policy(conn, body, user, item_id)


@router.get("/policies/{item_id}/export", responses={200: {"content": {"application/zip": {}}}})
def export_policy(item_id: int, conn: DB, user: Annotated[dict, Depends(access(""))]):
    """Export immutable local YAMLs. A policy key alone cannot read rule source."""
    row = conn.execute("SELECT published_version FROM policies WHERE id=?", (item_id,)).fetchone()
    if not row or not row[0]:
        raise HTTPException(404, "No published policy.")
    pins = revision(conn, "policies", item_id, row[0])["rules"]
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for rid, v in pins.items():
            rule = revision(conn, "rules", int(rid), v)
            source = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)
            validate_rule(source)
            archive.writestr(rule["id"] + ".yml", source)
    audit(conn, user, "policies.export", f"#{item_id} v{row[0]}")
    return Response(
        data.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="policy-{item_id}-v{row[0]}.zip"'},
    )


@router.get("/coverage")
def coverage(
    conn: DB,
    user: Annotated[dict, Depends(access(""))],
    group_id: int | None = None,
    policy_id: int | None = None,
):
    """Union of published revisions in desired scope and retained alert counts."""
    where = []
    params = []
    if group_id is not None:
        where.append("e.group_id=?")
        params.append(group_id)
    if policy_id is not None:
        where.append("coalesce(e.policy_id,g.policy_id)=?")
        params.append(policy_id)
    join = " FROM endpoints e LEFT JOIN groups g ON g.id=e.group_id "
    suffix = (" WHERE " + " AND ".join(where)) if where else ""
    counts = conn.execute(
        "SELECT a.technique,count(*) "
        + join
        + """ JOIN events a
        ON a.endpoint_id=e.id AND a.category='alert' AND a.technique!='' """
        + suffix
        + " GROUP BY a.technique",
        params,
    )
    observed = {k: n for k, n in counts if k in ATTACK["techniques"]}
    selected = set()
    if group_id is not None:
        selected.update(
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT coalesce(e.policy_id,g.policy_id)" + join + suffix, params
            )
        )
        group = conn.execute("SELECT policy_id FROM groups WHERE id=?", (group_id,)).fetchone()
        if group and (policy_id is None or policy_id == group[0]):
            selected.add(group[0])
    elif policy_id is not None:
        selected.add(policy_id)
    else:
        selected.update(
            r[0]
            for r in conn.execute("SELECT id FROM policies WHERE published_version IS NOT NULL")
        )
    pins = set()
    for item in catalog(conn, "policies")["items"]:
        if item["id"] in selected and item["approved"]:
            pins.update(item["approved"].items())
    assigned = []
    for rid, v in sorted(pins):
        doc = revision(conn, "rules", int(rid), v)
        assigned.append({"id": int(rid), "version": v, "name": doc["name"], **summary(doc)})
    return {**ATTACK, "assigned": assigned, "observed": observed}
