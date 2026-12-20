# Splunk Enterprise Security

Run one collector per feed on a trusted integration host. The [Python example](https://github.com/arhodges20/Panoptic-Fibratus/blob/codex/panoptic-initial-development/examples/poll.py) reads Panoptic over HTTPS and sends selected fields to Splunk HTTP Event Collector (HEC). The console manages polling keys. The collector holds the destination token and checkpoint.

## Set up a small test

1. Configure [private HTTPS](INSTALLATION.md) and verify the collector trusts both server certificate chains. Grant the collector access to the Panoptic management address and Splunk HEC. No inbound access to Windows is needed.
2. In Panoptic **API keys**, create a key scoped to `alerts`. Use a different key for each feed. Production ingestion and keys are disabled in the synthetic demo.
3. In Splunk, create or choose a restricted index such as `panoptic`. In **Settings → Data Inputs → HTTP Event Collector**, enable HTTPS and create a dedicated token restricted to this index. Make it the token's default index. The example supplies a sourcetype per event and relies on this default index. Use a token with indexer acknowledgment disabled for this example. If your deployment requires acknowledgment, use a collector supporting HEC channels and confirmation polling.
4. On the integration host use Python 3.11+ and the repository checkout. In Bash, replace both example origins with your own. Use the exact HTTPS listener, including the port if necessary. The script appends `/services/collector/event` and refuses redirects. For private CAs, set `SSL_CERT_FILE` to a PEM bundle containing the issuers for both services.

```bash
umask 077
mkdir -p "$HOME/.local/state/panoptic"
export PANOPTIC_URL=https://panoptic.example.org
export SINK_URL=https://splunk.example.org:8088
read -rs -p "Panoptic API key: " PANOPTIC_KEY && echo
read -rs -p "Splunk HEC token: " SINK_TOKEN && echo
export PANOPTIC_KEY SINK_TOKEN
python3 examples/poll.py alerts "$HOME/.local/state/panoptic/splunk-alerts.json" --target splunk --pages 1
unset PANOPTIC_KEY SINK_TOKEN
```

The command sends up to 50 of the **oldest retained** alerts on the first run. Test with an approved lab data source. The collector leaves command lines, original evidence, comments and audit details in Panoptic. Usernames, hostnames and process names may still identify people or devices. Restrict the index, search roles and retention accordingly.

## Verify and schedule

Run this search with a time picker covering the original event times. HEC receives the source timestamp as Unix seconds. Inspect a sample and compare the end of `event.id` with the Panoptic ID.

```spl
index=panoptic sourcetype="panoptic:alerts"
| spath
| table _time event.id host.name rule.name log.level panoptic.status
```

After verification, schedule the same command with a dedicated account and a protected secret store. Remove `--pages 1` to allow ten pages per run. Start with a one-minute interval. Prevent overlapping jobs. Use a separate checkpoint path and matching Panoptic key when changing feeds.

| Source path | Feed argument | HEC sourcetype | Suggested use |
| --- | --- | --- | --- |
| `/api/v1/alerts` | `alerts` | `panoptic:alerts` | Triage matching detections |
| `/api/v1/events` | `events` | `panoptic:events` | Investigate selected lab telemetry |
| `/api/v1/audit` | `audit` | `panoptic:audit` | Review use of the console |

The script advances the cursor after HTTP success and HEC `code=0`. This indicates acceptance. Check actual indexing separately. A lost response or a crash before checkpointing can replay a page. Splunk does not enforce uniqueness on `event.id`. Reconcile with that field and use `dedup` in searches or a lookup tracking previously handled IDs in scheduled detections. Track checkpoint age and alert on job failure before the retention window expires. Triage changes to an already-polled detection do not issue new IDs.

## Field mapping and CIM

The JSON object in the HEC event uses nested fields. Use `spath` at search time, or deploy a tested sourcetype configuration with `KV_MODE = json`. Avoid extracting JSON at both index time and search time.

| Collector field | Candidate CIM field | Notes |
| --- | --- | --- |
| `host.name` | `dest` | Endpoint name. Splunk's built-in host may identify the collector. |
| `user.name` | `user` | Sensor-reported user or console actor for audit |
| `rule.name`, `log.level` | `signature`, `severity` | Alerts only. Preserve unknown severity. |
| `process.name`, `process.pid` | `process_name`, `process_id` | Use Endpoint.Processes only for confirmed process records |
| `process.parent.name`, `process.parent.pid` | `parent_process_name`, `parent_process_id` | May be missing |
| `event.action` | Source-specific operation | Carries rule name, event name or audit action. Never infer that a process was blocked. |

Define event types, tags, field aliases and calculated fields in a local Splunk app. Validate the target model with the CIM add-on before enabling acceleration or an ES correlation search. The collector does not create ES findings or install a Splunk app.

### Review high-severity activity

```spl
index=panoptic sourcetype="panoptic:alerts"
| spath
| search log.level IN ("high", "critical")
| dedup event.id
| stats count latest(_time) AS last_seen by host.name rule.name log.level
| convert ctime(last_seen)
| sort - count
```

### Review changes to integration access

```spl
index=panoptic sourcetype="panoptic:audit"
| spath
| search event.action IN ("key.created", "key.revoked")
| dedup event.id
| table _time user.name event.action event.id
```

## Other collectors and troubleshooting

A Splunk modular input or existing REST collector can implement the [polling contract](API.md). Start with `GET /api/v1/alerts?cursor=0&limit=50`, split the `items` array, persist `next_cursor` only after the destination accepts all rows, and allowlist the fields you need. Never send a Panoptic key to HEC.

- HTTP 401 or 403 can come from either service. Check the key's scope, HEC token state, allowed index and firewall. Rotate each credential independently.
- If HEC returns a nonzero code, check the HEC error description, listener, token index, batch size and acknowledgment requirements. Keep the checkpoint until the failure is understood.
- For empty results, check the retained source feed first, then the destination index, sourcetype, original timestamps and search permissions. Replay only into a controlled test index with a fresh checkpoint.
- Collector tests simulate the HEC response. Verify TLS, permissions, ingestion, field extraction and ES behavior against your own Splunk deployment.
