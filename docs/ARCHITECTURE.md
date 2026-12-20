# Architecture and data model

One application serves the compiled React console, operator documentation and versioned REST API. The server has no external runtime dependencies beyond its writable volume and the private HTTPS proxy used for network clients. All code paths run in one Uvicorn process. Multiple workers or replicas would need shared rate limits and migration coordination.

```mermaid
flowchart LR
    S[Windows Fibratus] -->|HTTPS Basic JSON batches| P[Private TLS proxy]
    A[Analyst browser] -->|HTTPS cookie| P
    I[SIEM collector] -->|HTTPS scoped GET| P
    P -->|Private Docker network or loopback| V[FastAPI]
    V --> D[(SQLite WAL)]
    V --> W[Local static console and guides]
    A -->|Reviewed policy ZIP via operator| S
    S -->|Optional HTTPS heartbeat and policy pull| P
    I --> E[Elastic or Splunk]
```

## Data path

- The HTTP layer requires bounded JSON writes and checks browser origins. The sensor handler looks up a per-host credential digest, applies rate and concurrency limits, expands optional gzip, validates the full batch and binds every event to that enrollment. It normalizes time to UTC microseconds, preserves the original JSON object and commits insertions and receipt state together. Missing metadata stays unknown.
- A nonempty rule marker selects the detection dataset. Other events retain a category for process, thread, module, memory, file, registry, network and other activity. A canonical JSON fingerprint per endpoint deduplicates exact retries during retention. The saved JSON preserves values, not original wire formatting. Distinct identical events without unique source fields can collapse.
- The dashboard aggregates event time into 24 intervals. Polling uses increasing database IDs so late-arriving evidence is discoverable. Content search scans retained text including raw JSON. The chronological workspace correlates by host, process names and observed parent IDs. PID reuse and missing parents limit the tree. Inspect the underlying records before drawing conclusions.
- The hourly maintenance job expires data by server receipt time. The database can reuse deleted pages. Monitor disk space including the WAL and space for snapshots. The age limit cannot protect against a sudden volume spike. A saturated receiver can reject batches that the sensor never replays.

## Schema version 3

SQLite foreign keys and WAL are enabled. Startup initializes tables under a migration transaction, checks `PRAGMA user_version`, and refuses a newer database. The demo uses a separate file and volume. Read [backup and recovery](BACKUP_RESTORE.md) before schema changes.

| Tables | Important keys and relationships |
| --- | --- |
| users, sessions | Case-insensitive unique username and Argon2id password hash. Session digest maps to user ID and absolute expiry. |
| keys | Unique digest, JSON read scopes, creation, last use and revocation flag. |
| groups, endpoints | Group selects a default policy. A host may override it. Unique configured hostname and unique nullable credential digest. Last success and failure fields drive health. |
| events | Monotonic ID, endpoint FK, fingerprint, event and receipt time, category, normalized fields, raw JSON, analyst state and JSON tags. Indexed by source, category and time. |
| comments | User, time and text linked to an event. Cascades on expiry. |
| failures | Authenticated source, server time and reason for attributable rejections. |
| rules, policies | Stable ID, UUID, display name, latest revision and optional published revision. |
| revisions | Composite key of kind, item ID and version. Immutable JSON document plus publication flag, author and timestamp. Policy documents pin rule revision numbers. |
| deployments | One row per participating endpoint. Delivery choice, optional pin, heartbeat, last active digest and last error. |
| offers | Endpoint and content digest map to policy ID and revision. Retained for offline reports until credential rotation. |
| deployment_history | Timestamped requests, offers, connection, activation and error history. Expires with the detection retention window. |
| investigations | Session ID, owner and endpoint, reason, opening time, deadline and optional early close. |
| investigation_entries | Session actions and notes by actor and server time. Cascade on session expiry cleanup. |
| investigation_pins | Session and event references. Removing either removes the pin. |
| audit | Monotonic ID, actor, server timestamp, operation and bounded detail. |

## Module map

`server/main.py` assembles the application. `core.py` provides database lifecycle and authorization, `auth.py` manages credentials, and `schemas.py` defines polling responses. `ingestion.py` handles transport while `fibratus.py` holds the pinned wire contract. Inventory, records, dashboard and rules have separate routers. `deployments.py` resolves publications and handles the [native sync client](../native/client/client.go). `live.py` pages through received records and prepares local handoffs. The [investigation router](../server/investigations.py) records analyst sessions and scoped evidence queries. Demo generation is isolated in `demo.py`. The console lives under `web/src` and collectors run independently from `examples`.

SQLite avoids a separate database server, database account and bootstrapping service on a small VM. One writer serializes changes. For sustained fleet telemetry, measure queue pressure, database growth and query latency before considering a PostgreSQL migration or durable broker. No throughput benchmark is claimed.
