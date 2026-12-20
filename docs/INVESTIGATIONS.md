# Investigation sessions

Use a session to review activity from one enrolled endpoint, save the relevant records and write a timeline for follow-up. The queries read data already received by Panoptic. No connection to Windows, remote shell, or new sensor software is involved.

## Run a review

1. Open **Investigation sessions → New session**, choose an endpoint, describe the reason and select 15, 30 or 60 minutes. You can also select **Start session** from an endpoint, a detection, an event or a [live activity](LIVE_INVESTIGATION.md) record. Starting from a record pins it automatically. For more than 500 hosts, start from **All endpoints**.
2. Review the collection mode, last accepted batch, rejection and management heartbeat. These timestamps describe separate signals. A missing heartbeat is normal for stock Fibratus. Use **Refresh** to update the host and history.
3. Choose a lookback and optionally enter an exact process name. Select **Recent**, **Alerts**, **Processes**, **Network**, **Files** or **Registry** to run a query. Each click records the filter and result count. Run it again for newer records. The server returns up to 50 matches ordered by receipt time, newest first. Lookback choices range from 15 minutes to seven days, subject to retention. Process matching ignores ASCII case.
4. Select a record name to inspect its evidence. Pin relevant records and add notes to document your findings. Return via **Investigation sessions** to continue working. Notes are permanent for the life of the session history. Keep credentials and sensitive raw payloads out of notes and session reasons.
5. Choose **End session** to close it early. Closing the browser leaves it active until the server deadline. Closed and expired sessions remain available for review. **Export JSON** downloads a summary with the reason, timestamps, current host information, notes, history and remaining pinned records. Protect the file as sensitive incident data.

**Try the demo.** Open the synthetic PowerShell detection on FIN-WS-001. Start a session and choose Recent. Compare the process IDs on the process creation, detection and outbound connection. Pin the connection and add a note explaining what the records establish. Synthetic demo activity stops advancing after initial seeding.

## Limits and retention

- Analysts see their own sessions. Administrators can review, export or close any session. Only the owner can run queries, change pins or add notes. Read-only accounts, detection engineers and SIEM keys have no session access.
- Each owner can have five active sessions. Each session supports up to 50 simultaneous pins and 200 combined query, pin, unpin and note actions. The server enforces these limits and the deadline. Expiry ends editing within this workspace. It does not change other console permissions.
- A detection-only source supplies only matched records. Use **Alerts** or **Recent** for these. Activity categories show retained telemetry, so an empty process or network view cannot establish that the host was idle. A process ID may be reused.
- Pins reference existing events. Pruning the underlying record removes its pin. The session retains the pin action and record ID in its history. Session metadata, notes and query filters can outlive the raw event. They expire under `PANOPTIC_RETENTION_DAYS` after closure or expiry. Hourly cleanup also runs at startup.
- The export excludes raw event JSON, command lines and unpinned query results. It reflects the information available at export time. Store it separately if required. Session actions and exports also write to the global audit log. The audit entries use identifiers and omit notes, reasons and filters. This history is stored in the application database and is subject to its administrative controls.
