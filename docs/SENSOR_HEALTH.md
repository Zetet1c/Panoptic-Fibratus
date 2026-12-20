# Interpreting sensor activity

Panoptic can verify a credential, the declared hostname and the arrival time of a valid batch. The HTTP output carries no periodic health report. A user with the endpoint password can submit fabricated telemetry. Corroborate critical findings locally.

## Health classification

The first matching condition wins. The optional [enrollment helper](ENROLLMENT.md) reports service status and configuration separately every five minutes. Freshness uses the server clock. A service report cannot attest to rule execution.

| Label | Condition | What to check |
| --- | --- | --- |
| Degraded | There was a recorded authenticated batch rejection in the last day and no later successful receipt. | Check host spelling, enrollment mode, schema, compression and logs on Windows. |
| Degraded | A check-in within 15 minutes reports a service, validation or inventory problem. | Review Task Scheduler and Fibratus logs. |
| Running | A check-in within 15 minutes reports a running service and no error. | Check Endpoint rules for pending changes. |
| Stale | A managed report is older than 15 minutes. | Check the task, system trust and connectivity. |
| Degraded | Setup failed without a more recent service report. | Review enrollment history. |
| Stale | A batch was accepted previously but the last success is older than 24 hours. | Check local service status and whether a matching event was expected. |
| Unknown | All other cases, including never seen and recently active. | Look at first and last receipts, then verify the engine on Windows. |

Activity is independent. Active means an accepted batch in the last day. Stale means older traffic. Unknown means no successful receipt. A retry containing only duplicates still proves communication. The inventory keeps last receipt times even after event expiry. The dashboard time picker scopes the chart, severity, rankings and activity records. The inventory totals remain a current snapshot. Event times come from the sensor. Failures use server time.

An authenticated rejection is recorded for malformed data, invalid encoding, oversize expanded data, host mismatch and unmarked traffic on a detection enrollment. Proxy rejections, wire size limits, bad credentials, throttling, backpressure and failures before contact cannot all be attributed to a particular sensor. The dashboard failure count is a lower bound.

## Check the host

1. Check Windows service state and local counters in elevated PowerShell.

   ```powershell
   Get-Service Fibratus
   & "$env:ProgramFiles\Fibratus\Bin\fibratus.exe" stats
   ```

2. Inspect recent Fibratus logs for loading, transport or certificate errors. Validate a candidate using the [Windows guide](FIBRATUS_SETUP.md). Avoid sharing secrets from diagnostic output.
3. In a controlled lab, use the [Notepad check](DETECTION_RULES.md#a-local-pipeline-check) and compare the Windows Event Log with the feed. Check both machine clocks.

A healthy service, offline machine, quiet endpoint and broken certificate can look identical from the server. Healthy, Offline and Configuration Error require additional evidence. Panoptic never assigns these states from silence. Dropped batches, rule load errors, certificate expiry, effective policy and engine version remain unverified unless independently checked. The stock HTTP output does not provide those diagnostics.

## Management heartbeat

For the optional build, open [Deployments](DEPLOYMENTS.md) to see the latest management contact, self-reported engine version, activation failures and reported rule digest. Each heartbeat is independent of telemetry. A sensor can be current there and show stale event traffic here. Check the last contact timestamp even when a blocking assignment takes precedence. The client polls about once per minute. Five minutes without another heartbeat makes a previously connected, unblocked managed host stale.
