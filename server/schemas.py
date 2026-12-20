"""Public v1 polling contracts. Response models also allowlist fields returned to consumers."""

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

Item = TypeVar("Item")


class Result(BaseModel, Generic[Item]):
    items: list[Item]
    total: int
    next_cursor: int | None


class Event(BaseModel):
    id: int
    endpoint_id: int
    hostname: str
    timestamp: str
    received: str
    category: str
    name: str
    severity: str
    process: str
    parent: str
    command_line: str
    username: str
    tactic: str
    technique: str
    action: str
    pid: int | None
    ppid: int | None
    status: str
    assignee: str
    tags: list[str]
    raw: dict[str, Any]


class Audit(BaseModel):
    id: int
    timestamp: str
    username: str
    action: str
    detail: str


class Endpoint(BaseModel):
    checked: str | None
    service: str | None
    managed: bool | None
    setup: str | None
    id: int
    hostname: str
    group_id: int | None
    group_name: str | None
    policy_id: int | None
    policy_name: str | None
    mode: str
    created: str
    first_seen: str | None
    last_seen: str | None
    last_alert: str | None
    last_event: str | None
    ip: str
    os: str
    version: str
    notes: str
    tags: list[str]
    activity: str
    health: str
    reason: str
    alerts: int
    events: int


class Revision(BaseModel):
    id: int
    uid: str
    version: int
    published_version: int | None
    name: str
    draft_name: str
    description: str
    created: str
    author: str


class Mapping(BaseModel):
    severity: str
    enabled: bool
    tactic: str
    technique: str
    description: str
    tags: list[str]


class Rule(Revision, Mapping):
    approved: Mapping | None


class Policy(Revision):
    rules: dict[str, int]
    approved: dict[str, int] | None


class Health(BaseModel):
    status: str
    version: str


class System(BaseModel):
    database_bytes: int
    alerts: int
    events: int
    failures: int
    last_ingest: str | None
    last_poll: str | None
    retention_days: int
    raw_days: int
    version: str


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    schema_version: int = Field(alias="schema")
