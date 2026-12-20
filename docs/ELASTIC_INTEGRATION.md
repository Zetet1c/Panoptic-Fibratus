# Elastic Security

Use one collector per feed. Elastic Agent can import alerts directly with the [Custom API using Common Expression Language integration](https://www.elastic.co/docs/reference/integrations/cel). The [Python collector](https://github.com/arhodges20/Panoptic-Fibratus/blob/codex/panoptic-initial-development/examples/poll.py) also handles events and audit entries. Both poll the Panoptic management server. Neither installs anything on the Windows sensor.

## Before you start

1. Set up [HTTPS](INSTALLATION.md), with a DNS name and CA chain trusted on the collector. Restrict management ingress to approved networks.
2. In **API Keys**, create a key with only the `alerts` scope. Copy it directly to the destination secret field. Create separate keys for other feeds or consumers.
3. Review data handling. Poll responses may contain sensitive evidence. The examples send selected fields, including usernames, hostnames and process names. They omit command lines, raw evidence, audit detail and investigation notes. Keep HTTP tracing off.
4. Use one stable origin for each Panoptic database. A new installation at an old address can reuse IDs. In that case use a new namespace or stream and a fresh cursor.

## Option A · Elastic Agent for detections

In Kibana Dev Tools, install the pipeline below. The Agent sets collection time itself. This pipeline replaces it with detection time and uses a deterministic document ID on retries.

```json
PUT _ingest/pipeline/panoptic-alerts-v1
{
  "description": "Use Panoptic detection time and stable IDs",
  "processors": [
    {"set":{"field":"event.ingested","value":"{{{_ingest.timestamp}}}"}},
    {"set":{"if":"ctx.panoptic?.timestamp != null","field":"@timestamp","copy_from":"panoptic.timestamp"}},
    {"remove":{"field":"panoptic.timestamp","ignore_missing":true}},
    {"set":{"if":"ctx.event?.id != null","field":"_id","copy_from":"event.id"}}
  ]
}
```

Add **Custom API using Common Expression Language** to an Elastic Agent policy assigned to **one** collector. Use these settings.

| Setting | Value |
| --- | --- |
| Dataset name | `panoptic.alerts` |
| Namespace | `default` |
| Resource URL | `https://panoptic.example.org/api/v1/alerts` with no trailing slash or query |
| Resource interval | `1m` |
| Token Auth Type | `Bearer` |
| Token Auth Value | Panoptic API key, without prefix |
| Program | Paste [alerts.cel](https://github.com/arhodges20/Panoptic-Fibratus/blob/codex/panoptic-initial-development/examples/alerts.cel) |
| Ingest Pipeline | `panoptic-alerts-v1` |
| Initial CEL state | Leave empty |
| Tags | Include `forwarded` so host fields identify the endpoint |
| Resource SSL Configuration | For a private CA, set `certificate_authorities: ['/etc/panoptic/ca.pem']` on the collector |

Save and deploy. The program starts at cursor zero, requests up to 50 rows and follows full pages. Filebeat persists the cursor after publishing the batch. A non-200 response produces an error event and leaves the cursor in place. See the [CEL input reference](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-cel) for execution budgets and retry settings.

## Option B · Python 3.11+ and Elasticsearch Bulk API

Create a data stream in Kibana Dev Tools using an existing compatible logs data stream template. Repeat with `events` or `audit` for the corresponding scope.

```http
PUT _data_stream/logs-panoptic.alerts-default
```

Create an Elasticsearch API key with `create_doc` and `auto_configure` on the exact stream. Dynamic field mappings require the second privilege. If your administrators preinstall all required mappings, test whether you can omit it. A create-only key on a new default stream may return a per-item 403. Use its **encoded** value. For a dedicated alerts collector, a security administrator can create a time-limited key from Kibana Dev Tools. Store the result securely and rotate before expiry.

```http
POST /_security/api_key
{
  "name": "panoptic-alerts",
  "expiration": "30d",
  "role_descriptors": {
    "writer": {
      "indices": [{"names":["logs-panoptic.alerts-default"],"privileges":["create_doc","auto_configure"]}]
    }
  }
}
```

From the repository root on the collector, run in Bash. Adjust the origins and use a trusted CA bundle, for example `export SSL_CERT_FILE=/etc/panoptic/combined-ca.pem` with the issuers of both services. The script refuses redirects and HTTP.

```bash
umask 077
mkdir -p "$HOME/.local/state/panoptic"
export PANOPTIC_URL=https://panoptic.example.org
export SINK_URL=https://elastic.example.org:9200
read -rs -p "Panoptic API key: " PANOPTIC_KEY && echo
read -rs -p "Elasticsearch encoded API key: " SINK_TOKEN && echo
export PANOPTIC_KEY SINK_TOKEN
python3 examples/poll.py alerts "$HOME/.local/state/panoptic/elastic-alerts.json" --target elastic
unset PANOPTIC_KEY SINK_TOKEN
```

The collector runs once, up to ten pages of 50 records. Schedule it once per minute with a dedicated account and protected environment, preventing overlaps. Increase `--pages` for a backlog within the [API limit](API.md) of 120 requests per minute per key. The stream follows `logs-panoptic.<feed>-default`. Each page checkpoints only after every item succeeds or reports an existing ID. Inspect stderr and the exit code. Use a unique private checkpoint file per feed and destination. To verify the first delivery, query `GET logs-panoptic.alerts-default/_search?size=1&sort=event.created:desc` in Kibana Dev Tools and compare the last segment of `event.id` with the Panoptic ID. Omit `--target elastic` and use a separate checkpoint to inspect JSON lines locally.

## Field mapping and searches

| Panoptic | Elastic |
| --- | --- |
| timestamp, received | `@timestamp`, `event.created` |
| Source origin, feed, id | `event.id`, document `_id` |
| hostname, endpoint_id | `host.name`, `host.id` |
| process, pid, parent, ppid | `process.name`, `process.pid`, `process.parent.name`, `process.parent.pid` |
| username | `user.name` |
| Detection name, severity, status | `rule.name`, `log.level`, `panoptic.status` |
| tactic, technique | Agent preserves `panoptic.tactic`, `panoptic.technique`. Python maps `threat.tactic.name`, `threat.technique.id` and nested `subtechnique.id` where present |
| Event name, category | Python uses `event.action`, `panoptic.category` |
| Audit action | Python uses `event.action` |

In Discover, select `logs-panoptic.*-*` and a time range covering the original detection. Try these KQL searches individually.

```text
event.dataset: "panoptic.alerts" and log.level: ("critical" or "high")
host.name: "FIN-WS-001" and process.name: "powershell.exe"
event.dataset: "panoptic.audit" and user.name: *
```

External alerts appear as log documents. To create Elastic Security alerts, configure a reviewed custom query rule against the data stream. Use ingestion time as a timestamp override for late arrivals. An optional `logs-panoptic.health-default` stream could store periodic status snapshots from a separate monitor. The public health endpoint reports service availability only.

## Reliability and diagnosis

- Compare the latest IDs in Discover and Panoptic before relying on a collector. The cursor follows insertion order. Triage edits to existing rows do not replay. Poll more frequently than retention and monitor the age of the latest received record.
- Retries reuse IDs. Elasticsearch enforces uniqueness in the current backing index only. A replay after rollover may duplicate events. Use `event.id` when reconciling. Keep checkpoints with backups.
- For 401 or 403, check key revocation, scope, the exact Bearer prefix and destination privileges. Rotate by testing a second key with the existing collector before revoking the original. For 429, reduce the poll rate and wait for the next window. For a TLS error, verify names, system time and CA trust. Keep certificate validation enabled.
- For empty results, check the scope, retained data, original timestamps, pipeline errors and Fleet logs. Raw mode and detection mode have different outputs. See [Fibratus setup](FIBRATUS_SETUP.md).

## Verification boundary

The CEL example was exercised against synthetic responses in Filebeat 9.2.3. A disposable Elasticsearch 8.17.3 node accepted 51 synthetic detections over verified HTTPS from the Python collector in two pages. Replaying from zero against the same backing index left 51 documents. The pipeline was installed and simulated with a test document. Unit tests also cover partial failures. Verify Fleet deployment, API key privileges, ingest pipeline behavior, mappings, stream rollover and search results against your own stack. Key use in Panoptic confirms an API read only.
