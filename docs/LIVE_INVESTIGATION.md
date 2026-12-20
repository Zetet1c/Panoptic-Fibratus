# Live activity and investigation handoff

Open **Live activity** to follow detections and events Panoptic has received. All signed-in console users can read the feed. It works from retained records and never opens a session to an endpoint. It cannot run commands, isolate a host or change a policy. Demo mode shows stored synthetic records only.

## Follow a host

1. Select an endpoint or open **Live activity** from its details. The selector lists the first 500 hosts by name. For larger inventories, use **All endpoints** to find the host.
2. Choose a category or enter an exact process name such as `notepad.exe` and press Enter. Selecting a host or process in the table filters directly. A bookmark such as `#live?endpoint=1&category=alert` opens that host's detections. Filter changes restart the feed at the latest records.
3. Select a record name to pause and compare its event time with the time Panoptic received it. **Inspect evidence** opens the stored record. **Process tree** opens the host's workspace. Close the dialog to continue following, or use **Pause** and **Resume** for a longer review.

Analysts and administrators can choose **Start session** on a record to open a [time-limited investigation](INVESTIGATIONS.md) with that record pinned.

The table presents the newest receipts first. A delayed event can appear above events with newer sensor timestamps. **Last check** measures the last successful read from Panoptic. Check the host's ingestion mode, last accepted batch and last rejection when investigating a quiet feed. A detections-only host may report nothing for an extended period even when healthy. See [Sensor health](SENSOR_HEALTH.md).

The browser checks every three seconds while visible and following. It checks every half second while catching up and retries errors after ten seconds. A hidden tab or an open record pauses polling. Resuming continues from the previous cursor, subject to retention. The initial view shows up to 100 matches from the latest 5,000 record IDs. This tab keeps at most 300 rows. Use **Workspace** for older evidence.

## Configure optional review destinations

Administrators can enable either destination in the production service's `.env` file. Use trusted, organization-approved console URLs. For example, replace the sample Kibana hostname with the actual host.

```dotenv
PANOPTIC_KIBANA_URL=https://kibana.example.org/app/security
PANOPTIC_DEFENDER_URL=https://security.microsoft.com
```

Recreate the service with `docker compose up -d --wait panoptic`. Leave a variable empty to disable its destination. Use a plain HTTPS hostname, optional port and simple path within 512 characters. Credentials, query strings, fragments, percent escapes and relative path segments are rejected. Invalid destinations stay hidden. Demo mode disables both destinations.

Sign in as an analyst or administrator and select a retained record. Choose **Prepare for Kibana** or **Prepare for Microsoft Defender**. Review the destination and the local JSON summary, which includes only the Panoptic record ID, hostname, event timestamp, process name, PID and technique. Panoptic logs the actor, product and event ID under `handoff.prepared`.

**Open** launches the configured URL in a separate tab without adding event details or sending a referrer. **Copy reference** writes the displayed summary to the clipboard. Treat host and process identifiers as sensitive and follow your organization's handling rules before pasting anything. The operator signs in to the external console separately. Panoptic does not transmit the reference, verify a match or track any subsequent actions. The audit entry confirms preparation only.

## Console API

Both routes require a console session. Collector API keys cannot use them.

- `GET /api/v1/live?endpoint_id=1&category=alert&limit=50` reads the latest matches. Optional `process` matches a full name using SQLite's case-insensitive comparison. The limit ranges from 1 to 100. Records arrive in ascending insertion order. Raw payloads and command lines are omitted.
- Request the next page using the same filters and `cursor` set to the previous `next_cursor`. Each request scans at most 5,000 IDs. Advance even after an empty page because filtered and expired records can leave gaps. Follow `more` to catch up. If the cursor exceeds the server sequence after a restore, `reset` is true. Replace the local list with the returned latest records.
- `POST /api/v1/live/handoff` accepts a JSON body such as `{"event_id":42,"product":"Kibana"}`. It prepares the local reference for an authorized analyst or administrator. The server selects the URL. An unavailable record or destination returns HTTP 404.
