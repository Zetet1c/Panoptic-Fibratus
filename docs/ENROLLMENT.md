# Enroll and manage a Windows sensor

Use this release candidate on an isolated x64 Windows 11 VM you administer. The helper is unsigned. Fibratus stays on its official 3.1.1 MSI. Some stock rules can take response actions. Review those defaults before installing. Allow a maintenance window for service restarts.

## Prepare the portal once

1. Back up the existing deployment before upgrading. Use the same Compose project, data volume, portal volume and private address. Build the console from the [matching release](https://github.com/arhodges20/Panoptic-Fibratus/releases/tag/v0.2.0-rc.3).
2. Configure [private HTTPS](PORTAL_ACCESS.md) and establish trust on the administrator PC before signing in. The setup wizard copies the public Caddy CA to the console for guided setup. For external HTTPS, use a certificate already trusted on Windows including by SYSTEM. The console needs an HTTPS origin reachable from Windows. Use an approved VPN or private network. Sensors need no inbound port.
3. If upgrading Caddy, recreate the portal to load its updated route list. For another proxy, allow sensor POST requests to `/api/v1/ingest`, `/api/v1/sensor/pair`, `/api/v1/sensor/preflight`, `/api/v1/sensor/enroll`, `/api/v1/sensor/enrollment-status` and `/api/v1/sensor/check-in`. Preserve Authorization and keep management routes restricted. Do not log credentials or request bodies.

## New endpoint

1. In **Sensor enrollment → Guided setup** choose **Download Windows kit**. The console downloads the pinned helper from GitHub on the first request after startup and checks its SHA-256. The ZIP contains the unmodified executable and a small portal profile with no credentials. Keep both files together and use trusted distribution. Sensor-only hosts do not need console access.
2. On Windows choose **Extract All**, then double-click **Panoptic-Enroll.exe** and approve elevation. The helper is unsigned. Check its SHA-256 against **Kit details** or the release checksums if the file changes hands. Do not bypass organizational restrictions on unsigned software.
3. Verify the hostname and HTTPS portal. For a new private Caddy root, compare the **entire** file SHA-256 with the trusted portal or Ubuntu wizard. Confirm only if they match. Windows will trust this CA for all sites and users. The helper validates the portal against the kit CA in memory and waits for approval before importing it. It leaves existing roots untouched.
4. On the administrator PC, match the request number and hostname with Windows, enter the displayed eight digits, optionally select a group and choose **Approve** within ten minutes. The group policy is captured at approval. Deny unknown requests. A code without the matching device proof cannot enroll a host.
5. Keep the Windows window open. After approval the helper verifies machine trust and authorization, downloads and verifies the signed 3.1.1 MSI from GitHub if absent, registers the host and configures detection forwarding. Choose **Yes** for a visible five-minute SYSTEM task that reports health and applies rule updates. Choose **No** for one inventory report. The sensor continues sending detections in both cases.
6. The console refreshes about every four seconds. Look for **configured**, the check-in time and **running**. A blank latest receipt is normal before the first match. Recent requests appear for one hour, with up to 100 shown and pending requests first. Open the host in [All endpoints](ENDPOINT_MANAGEMENT.md) for ongoing status, rules and activity.

### If setup stops

- **No kit**. Check the console can reach GitHub and its release asset hosts. If the public CA is missing, rerun the Ubuntu wizard. A sensor-only IP cannot sign in or download the kit.
- **No request**. Check the address, clock, private network and allowed sensor subnet. If the portal was rebuilt, verify the new CA on the administrator PC and download a fresh kit. Never disable TLS verification.
- **Expired or denied**. Restart the helper and use the new request number. Revoke an unused approved grant in the advanced token list. An approval grants one registration within ten minutes. Repeated launches can leave multiple requests for the same hostname.
- **Already registered**. Keep the existing endpoint history. Use adoption for a compatible existing installation. If setup failed after registration, follow the recovery steps below. A CA added with consent remains trusted if a later stage fails. Remove it through Local Computer certificate management only after verifying its identity and dependencies.

## Advanced token deployment

Select **Advanced · Tokens & adoption**. Windows must already trust the portal in the Local Computer store.

1. As an administrator open **Create token**. Choose a group and optionally a published policy. Leave both blank for stock defaults. A token is valid for one device for 24 hours by default. Copy it once into a secure channel. Keep it separate from the installer.
2. Keep the token dialog open. Choose **Copy install command**, review it and paste into elevated PowerShell on Windows. It downloads the matching GitHub helper to a temporary folder in Program Files, checks the pinned SHA-256 before launching and removes its temporary copy on exit. No token appears in the command.
3. Skip this step if you used the command. For manual deployment download **Panoptic-Enroll-windows-amd64.exe** and **SHA256SUMS** from the same release. Compare the digest via a trusted channel, then run the verified file with your own origin.

```powershell
Get-FileHash .\Panoptic-Enroll-windows-amd64.exe -Algorithm SHA256
# Stop unless the hash matches.
.\Panoptic-Enroll-windows-amd64.exe -origin https://panoptic.home.arpa
```

4. Confirm the physical DNS name and address, then paste the token at the hidden prompt. The helper checks the portal and validates token availability before consuming a slot. If Fibratus is absent, the helper downloads the pinned GitHub MSI, checks SHA-256 and Windows publisher trust, and installs it. Existing installations must use the stock service and default paths. The helper refuses conflicting outputs or an unsupported rule pack. It preserves local alert senders, validates a candidate with the installed CLI, protects the configuration and rolls back if the restart fails.
5. Choose **Y** for managed rules if you want regular health reports and changes from the console. This creates a visible Windows scheduled task named **Panoptic Sensor Check-in**. It runs a protected copy of this helper as SYSTEM every five minutes. Choosing **N** sends one inventory and leaves no scheduled task. Fibratus continues sending detections independently.
6. Open the token for registration and setup results, then **Sensor health** for service and ingest times. Use **Endpoint rules** to see the reported configuration. A successful installation can have no detections yet.

For approved software distribution, pass `-origin`, `-token-file` with a protected absolute local file and `-confirm`. Add `-managed` to explicitly request scheduled sync. Have the deployment tool remove the secret file after use. Avoid secrets in command lines, URLs and logs. Multi-use grants support up to 500 devices and expire after at most 168 hours. Revoke unused grants. Revocation blocks new registrations. Rotate a device credential separately to invalidate it.

## Already sending detections to Panoptic

Select **Advanced · Tokens & adoption → Already sending to Panoptic → Copy adoption command** and paste into elevated PowerShell. Keep the existing host and history. If it has the stock rule pack and a single matching Panoptic HTTP output, the equivalent manual command uses the verified helper with the existing origin.

```powershell
.\Panoptic-Enroll-windows-amd64.exe -adopt -origin https://panoptic.home.arpa
```

Adoption validates the existing device credential, hostname, local rules and configuration. It backs up the configuration and restarts Fibratus. Choose managed rules when prompted. It needs no new token. Use [manual onboarding](ENDPOINT_ONBOARDING.md) for other versions, custom paths, extra rule files, alternate outputs or raw lab forwarding. Do not run two policy delivery mechanisms on one device.

## Verify a real detection

1. Under **Detection rules → New rule**, review the supplied low-severity Notepad example and publish it.
2. Under **Endpoint rules**, select the test host, choose **Custom**, enable the published revision and confirm the change. A host setting overrides its group. **Inherit** removes the local override. A group applies to current and future members. Check the group and host-specific exceptions before confirming.
3. Wait for the next check-in or run the following once from an elevated terminal. A changed plan briefly restarts Fibratus. An unchanged plan leaves it running.

```powershell
.\Panoptic-Enroll-windows-amd64.exe -sync -origin https://panoptic.home.arpa
```

4. Check **Reported on** and the check-in time. Open Notepad on the VM, then **Telemetry** and select the host. Open the record to inspect the original JSON. Compare the match with local evidence and remove the test override after verification. [Sensor health](SENSOR_HEALTH.md) explains how to investigate a missing report.
5. The receiver stores records in Panoptic's SQLite database. No Elastic integration or API key is needed. The detection feed contains matched events. **Event explorer** contains raw events. **Telemetry** combines both. Stock raw forwarding bypasses local detection, so use a separate lab host for that mode. Panoptic cannot recover earlier events sent elsewhere or reconstruct all browsing URLs.

## What can change

The 3.1.1 catalog has 134 enabled-by-default rules. The helper verifies the original files and resolves approved changes through the local rule path list. It never edits the original rule files. The 50 rules declaring response actions are read-only. Additional published rules are restricted to 64 alert-only process detections using the [supported condition subset](DEPLOYMENTS.md). Each enabled custom rule pins the selected revision. Publishing a new revision requires a new deployment decision. Initial policies freeze at pairing approval or token creation. Group choices apply over that baseline, then host choices apply last. The separate **Deployments** page controls the optional custom Fibratus build.

Reported counts come from the last verified files and configured paths. Unknown hosts are excluded from the reported denominator. Missing telemetry alone cannot prove an offline sensor. A running service does not prove every rule executed. A compromised sensor can falsify its own reports. The helper accepts no commands, scripts, file paths or software updates from the portal.

## Recovery and maintenance

- **401 or 409 during setup**. Check token expiry, revocation and the exact host name. A registration consumes a use after the MSI check and before configuration activation. Duplicate registrations are refused. For a failed installation with a reserved host, correct the local issue, open the host in All endpoints and choose Sensor health → Rotate credential, use the [manual setup](FIBRATUS_SETUP.md) and adopt it. Keep the existing record.
- **Check-in failed or stale**. Check the task's last result, trust store and service logs. Local edits or an unsupported upgrade stop managed changes. Recover a known-good configuration and validate before restarting. After manual credential rotation, review settings and run adoption again. Decline another scheduled task if the original is still installed.
- **Stop management**. Disable or delete **Panoptic Sensor Check-in** in Task Scheduler. This stops future changes and periodic reports. The last working configuration remains. Restore a reviewed backup and restart to undo settings. Each activation retains an administrator and SYSTEM-only `Panoptic-*` directory under the Fibratus installation, including `fibratus.yml.bak`. Treat all backups as secrets. Keep directories referenced by active configurations, backups or tasks. Retire unused ones according to your retention policy.
- **Upgrade**. Pause scheduled delivery before updating Fibratus or restoring the server. Back up first. Verify the new release, rule pack and CLI on a VM. The helper rejects other sensor versions. There is no automatic upgrade. For a new helper version, retire the prior scheduled task and adopt with the verified replacement.

## Build and provenance

The helper builds from `enroll/` with Go 1.26.12 and `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -mod=readonly -o Panoptic-Enroll-windows-amd64.exe .`. The synthetic configuration tests use the official CLI extracted without installing a service. They leave live capture, task execution, real restart and rollback testing to an isolated Windows VM.

Catalog metadata and file digests derive from [Fibratus 3.1.1](https://github.com/rabbitstack/fibratus/tree/c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6/rules), Copyright 2019-2026 by Nedim Sabic Sabic and contributors, [Apache 2.0](https://github.com/rabbitstack/fibratus/blob/v3.1.1/LICENSE.MD). Regenerate with `python scripts/stock_catalog.py /path/to/pinned/checkout`. The helper does not redistribute the MSI.
