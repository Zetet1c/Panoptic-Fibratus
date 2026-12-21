# Panoptic REST API v1

Use `https://<your-private-host>/api/v1` as the base. Sign in to the console and open **Documentation → Interactive API reference** at `/api/docs`. Requests there use your active session and can modify production records. Download the generated OpenAPI schema at `/api/openapi.json`. The tables below document polling responses and cursor semantics.

## Poll detections

1. Follow [private HTTPS setup](INSTALLATION.md). Use a trusted server certificate and restrict network access to the collector.
2. As an administrator, choose **API keys → Create API key**. Name the consumer, select only `alerts` and copy the secret once into a protected store. The SIEM role uses scoped read-only keys. Demo mode blocks real keys.
3. Replace the example origin in this Bash snippet. Run it in a private terminal because output can contain raw evidence. The key is read silently and supplied through standard input. For a private CA, set `CURL_CA_BUNDLE` to the trusted CA file.

```bash
PANOPTIC_URL=https://panoptic.example.org
read -rs -p "Panoptic API key: " PANOPTIC_KEY && echo
printf 'Authorization: Bearer %s\n' "$PANOPTIC_KEY" |
  curl --fail-with-body --silent --show-error --header @- \
    "$PANOPTIC_URL/api/v1/alerts?cursor=0&limit=1"
unset PANOPTIC_KEY
```

A successful empty first poll returns `{"items":[],"total":0,"next_cursor":0}`. Here is a synthetic example with one item.

```json
{
  "items": [
    {
      "id": 37, "endpoint_id": 4, "hostname": "lab.example.org",
      "timestamp": "2026-01-01T12:00:00.000000Z",
      "received": "2026-01-01T12:00:03.000000Z",
      "category": "alert", "name": "Lab observation", "severity": "low",
      "process": "notepad.exe", "parent": "", "command_line": "",
      "username": "", "pid": 1800, "ppid": null,
      "tactic": "", "technique": "", "action": "",
      "status": "New", "assignee": "", "tags": [],
      "raw": {
        "timestamp": "2026-01-01T12:00:00Z", "host": "lab.example.org",
        "category": "process", "name": "CreateProcess",
        "ps": {"name": "notepad.exe", "pid": 1800},
        "meta": {"rule.name": "Lab observation", "severity": "low"}
      }
    }
  ],
  "total": 1,
  "next_cursor": 37
}
```

### Key scopes

| GET path relative to the base | Required scope | Result |
| --- | --- | --- |
| `/alerts` | `alerts` | Page of rule-marked events |
| `/events` | `events` | Page of remaining events, excluding detections |
| `/endpoints` | `endpoints` | Page of inventory rows, including notes and tags |
| `/audit` | `audit` | Page of administrative entries |
| `/rules`, `/policies` | Matching scope | Complete catalog with revision metadata |
| `/rules/{id}`, `/policies/{id}` | Matching scope | Source, document and history, optional `?version=N` |
| `/system` | `health` | Service statistics and retention |
| `/health` | Public | `{"status":"ok","version":"0.2.0-rc.3"}` when the database check succeeds |

One key can have multiple scopes. All retained records in each selected dataset are readable. Use a separate key for each consumer. To rotate, create a replacement with the same scopes, update the collector without resetting its checkpoint, verify delivery, then revoke the old key. API keys cannot read investigation comments, export policies, administer users or submit events.

### Pagination and filters

`/alerts`, `/events`, `/endpoints` and `/audit` return an `items` array, integer `total` and integer or null `next_cursor`. Set `limit` between 1 and 500. The default is 50.

- **Incremental collection** starts at `cursor=0`. The server returns matching IDs strictly greater than the cursor in ascending order. `total` counts matching rows after the cursor. `next_cursor` is the last delivered ID and stays unchanged on empty polls. Save it only after successful downstream delivery. Repeat full pages immediately within rate limits, then wait between polls.
- **Browsing** uses `offset=0&sort=id&order=desc` by default. `order=asc` reverses the order. Do not use browsing cursors for incremental collection. Cursor mode overrides ordering and offset.
- **Filters** include `q` for a literal substring, `since` and `until` for inclusive ISO 8601 times with offsets. Prefer UTC ending in `Z`. Times filter source event time, endpoint creation or audit time. Use insertion-order cursors without rolling time filters to catch late arrivals.
- **Detection and event filters** include `endpoint_id`, `severity`, `status`, `category`, `process`, `name`, `technique`, `tactic` and `assignee`. For example, `/alerts?endpoint_id=4&severity=high&cursor=0`. Inventory accepts `group_id`, `activity` and `health`. URL-encode spaces and literal plus signs.
- **Checkpoints** belong to one installation, feed, filter set and destination. IDs are stable within the database and may have gaps. Include the instance identity and feed in destination IDs. A restored database may reuse post-backup IDs. Reconcile destination data and checkpoint state during recovery. Changes to existing records, such as analyst triage or endpoint activity, do not replay. Periodically refresh inventory in full.
- **Catalogs** return all `items`, `total` and null `next_cursor`. Refresh these in full. Compare revision numbers to detect changes. A published revision indicates desired policy only.

### Record types

| Record | Fields and types |
| --- | --- |
| Detection or event | Integer `id`, `endpoint_id`, nullable integer `pid`, `ppid`, ISO strings `timestamp`, `received`, string array `tags`, original JSON object `raw`. Remaining fields in the example are strings. Empty values indicate missing context. Severity is `critical`, `high`, `medium`, `low`, `informational` or `unknown`. |
| Endpoint | Integer `id`, `alerts`, `events`. Nullable integer `group_id`, `policy_id`. Strings `hostname`, `mode`, `activity`, `health`, `reason`, `ip`, `os`, `version`, `notes`. Nullable names `group_name`, `policy_name`. String array `tags`. ISO `created` and nullable `first_seen`, `last_seen`, `last_event`, `last_alert`. Policy name includes group inheritance. |
| Audit | Integer `id`, ISO `timestamp`, strings `username`, `action`, `detail` |
| Catalog | Integer `id`, `version`, nullable integer `published_version`, strings `uid`, `name`, `draft_name`, `description`, `author`, ISO `created`. Rules include severity and mapping metadata. Policies include a `rules` object mapping rule IDs to pinned revisions. `approved` holds the published summary or pins, or null. |
| Revision | `source` YAML string, `document` object, `history` array with integer `version`, 0/1 `published`, ISO `created` and string `author` |
| System | Integers `database_bytes`, `alerts`, `events`, `failures`, `retention_days`, `raw_days`, nullable ISO `last_ingest`, `last_poll`, string `version` |

### Collector examples

The [standard-library collector](https://github.com/arhodges20/Panoptic-Fibratus/blob/main/examples/poll.py) supports Python 3.11+ and emits selected fields to JSON lines, [Elastic](ELASTIC_INTEGRATION.md) or [Splunk](SPLUNK_INTEGRATION.md). For JSON lines use a trusted account and run from the repository root.

```bash
umask 077
mkdir -p "$HOME/.local/state/panoptic"
export PANOPTIC_URL=https://panoptic.example.org
read -rs -p "Panoptic API key: " PANOPTIC_KEY && echo
export PANOPTIC_KEY
python3 examples/poll.py alerts "$HOME/.local/state/panoptic/jsonl-alerts.json" \
  >> "$HOME/.local/state/panoptic/alerts.jsonl"
unset PANOPTIC_KEY
```

Use distinct paths and appropriate permissions for each consumer. Apply retention and backups to local exports too.

## Console and sensor authentication

Console requests use an eight-hour HttpOnly SameSite=Strict cookie after `POST /setup` or `POST /login`. Use the console for privileged actions. Mutations require `Content-Type: application/json` and a known Content-Length. Send `{}` for an empty JSON body. Cross-origin browser writes are rejected. Requests other than ingestion have a 256 KiB body limit.

`POST /ingest` uses a separate endpoint credential. Use the [onboarding workflow](ENDPOINT_ONBOARDING.md) to generate HTTPS Basic credentials with username `panoptic`. The sensor submits an array of 1–1,000 native JSON events, optionally compressed with `Content-Encoding: gzip`. Limits are 4 MiB on the wire and 8 MiB expanded, with a maximum of 128 KiB per canonical event. Every hostname must match enrollment. Detection mode requires `meta["rule.name"]` on every event. Malformed batches fail as a unit. Success returns counts, for example `{"accepted":2,"duplicates":1,"schema":1}`. Exact repeats are identified per endpoint using the canonicalized event JSON while the original is retained. A match event does not necessarily correspond one-to-one with a Windows alert.

## Limits and errors

Scoped polling allows 120 requests per minute per key. Ingestion allows 600 batches per minute per sensor. The server also limits authentication attempts. Limits apply in memory per server process. Inspect HTTP status first. Application errors normally include a short explanation such as `{"detail":"Insufficient scope"}`. Proxies may send other formats.

| HTTP | Response |
| --- | --- |
| 400, 411, 413, 415, 422 | Check values, Content-Length, body limits, media type and batch shape. Repair the request before retrying. |
| 401, 403 | Check authentication, assigned scope, enrollment hostname and permitted origin. |
| 404, 409 | Refresh records, names and revision numbers before editing. |
| 429, 503 | Honor `Retry-After` when supplied, back off with jitter, keep the previous cursor and monitor storage. |

Poll well within [retention](INSTALLATION.md#storage-settings). An expired row cannot be recovered by moving the cursor backward.

## Deployment and investigation routes

Paths below are relative to `/api/v1`. Collector keys cannot access these routes.

- Console sessions can read `GET /deployments` for all enrolled hosts and `GET /deployments/{eid}` for published revision choices and the last 50 history entries. Compare `desired_digest` with `observed_digest`, `state` and `heartbeat`. Read [deployment states](DEPLOYMENTS.md#understand-each-state).
- Administrators can `POST /deployments` with `{"ids":[1],"enabled":true,"pinned_version":2}`. Omit the pin to follow the latest published assignment. Disable with `{"ids":[1],"enabled":false}` to request an empty managed set. A request updates up to 500 targets transactionally. The response counts requested changes.
- The optional native client uses `POST /sensor/sync` with HTTPS Basic enrollment credentials, a matching hostname, engine version and optional active digest, failed digest and error code. The response carries a JSON string bundle and its SHA-256 digest, or empty strings. Only previously offered digests for that endpoint can establish reported state. The sensor limit is 12 requests per minute. Raw enrollments and demo synchronization are blocked.
- Console users can follow `GET /live`. Analysts and administrators can prepare a review reference via `POST /live/handoff`. See [cursor and handoff details](LIVE_INVESTIGATION.md#console-api).

### Investigation sessions

All routes below require an administrator or analyst browser session. Analysts can only see their own sessions. Administrators can read, export and close any session. Only the owner of an active session can query, pin and take notes.

- `GET /investigations` accepts optional `state` (active, closed or expired), `offset` and `limit` (1–100). `POST /investigations` with `{"endpoint_id":1,"reason":"Review alert","minutes":30}` starts a session. An optional `event_id` pins a record from that host.
- `GET /investigations/{id}` returns the host summary, remaining pinned records and chronological history. Append the following paths for JSON POST requests.
- `/query` accepts `{"view":"alerts","minutes":1440,"process":"notepad.exe"}`. Views are recent, alerts, process, network, file and registry. Minutes can be 15, 60, 1440 or 10080. The process filter is optional. Results include `items`, `more`, `checked` and `history`.
- `/pins` accepts `{"event_id":1,"pinned":true}`. Use false to unpin. `/notes` accepts `{"body":"Reviewed activity"}`. POST `{}` to `/close` or `/export`. See [session limits and retention](INVESTIGATIONS.md#limits-and-retention).

## Stock enrollment and rule inventory

Guided setup requires a private HTTPS origin. An administrator session can download `GET /enrollment-kit` and read `GET /pairings` for verification details and recent setup progress. The helper generates a fresh 256-bit proof in memory and submits it as a Bearer value to `POST /sensor/pair` with hostname and version. The response carries a request ID, eight-digit code and approval flag. Poll every four seconds with the same proof. The admin list excludes the code and proof. The device name is self-reported.

Only an administrator can submit `POST /pairings/{id}/approve` with a string code and optional group_id or `POST /pairings/{id}/deny` with an empty object. Pending requests expire after ten minutes. Approval converts the stored proof digest into one host-bound use for ten minutes. The helper uses the same proof for preflight and registration. Rate limits per minute are 30 new requests and 1,500 polls including starts across the console, plus 30 approval attempts per administrator. Up to 64 requests may be pending. Keep the pairing route restricted to approved private networks.

Console routes use browser sessions. Administrators issue and revoke grants with `GET/POST /enrollment-tokens` and `POST /enrollment-tokens/{id}/revoke`. Only issuance returns a usable secret. The listing includes install and adoption commands without tokens. Signed-in users can browse `GET /endpoint-rules?scope=host&target=1` or `scope=group`, and `GET /telemetry` with record filters. Administrators can POST a scope, target, rule UUID in `uid`, published `revision` for custom rules and boolean `enabled` to `/endpoint-rules`. Use null for inheritance. Delivery is pull-based and requires local opt-in.

On a private HTTPS deployment the helper posts to `/sensor/preflight` without consuming a grant, then redeems it on `/sensor/enroll` with Bearer authorization. Device Basic authentication protects `/sensor/enrollment-status`, `/sensor/check-in` and `/ingest`. See [setup](ENROLLMENT.md) for restrictions and proxy routes. The management report carries a service state and configured IDs and fingerprints. It is independent of an accepted event batch.


## Device views

Signed-in users can request `GET /api/v1/endpoints/{id}` for the effective assignment and its published revision, plus the enrollment policy snapshot if available. These fields describe configuration intent. Use the last reported rule inventory for delivery evidence. Inventory supports sorting by `checked` for service check-in time.

`GET /api/v1/endpoints/{id}/history` requires a console session. It returns up to 50 recent entries in descending server time, each with `timestamp`, `kind`, `title` and `detail`. Only administrators see entries derived from the audit log. See [endpoint management](ENDPOINT_MANAGEMENT.md) for coverage and retention.
