<img src="web/public/panoptic.svg" alt="" width="54">

# Panoptic

A self-hosted security console for [Fibratus](https://github.com/rabbitstack/fibratus) on Windows. Review matched activity, investigate historical events, manage alert-only YAML and export evidence to a SIEM. Fibratus remains the only sensor. Panoptic runs in one container with a persistent database.

**Release candidate · live Windows validation pending.** This branch targets Fibratus 3.1.1. The Linux server, console and ingestion contract have automated checks. Compare local alerts against an isolated Windows 11 test machine before relying on delivery. Read the [compatibility matrix](docs/FIBRATUS_ARCHITECTURE.md).

![Panoptic dashboard with synthetic detections, severity breakdown and recent activity](docs/screenshots/dashboard.png)

## Start on Ubuntu

Use a private Ubuntu Server 24.04 VM with Docker Engine 28+, the Compose plugin, Git, two virtual CPUs, 4 GB RAM and local SSD space for events and a snapshot. A 4-core, 8 GB VM provides more room for building and investigation queries. The [installation guide](docs/INSTALLATION.md) starts with a clean VM.

```sh
git clone --branch v0.2.0-rc.3 https://github.com/arhodges20/Panoptic-Fibratus.git
cd Panoptic-Fibratus
sudo python3 scripts/setup.py
```

The wizard asks for the VM and administrator addresses and an optional sensor subnet. It configures Compose, starts the private HTTPS portal and prints the URL, public certificate location and one-time administrator setup token. Verify and [trust the public certificate](docs/PORTAL_ACCESS.md#3-trust-the-public-ca-certificate-once) before signing in. Keep the setup token private. You can also use [an existing HTTPS proxy](docs/INSTALLATION.md#private-https).

**Upgrading from v0.1.0?** [Back up](docs/BACKUP_RESTORE.md) and use the existing checkout and volumes when [switching to this release](docs/UPGRADING.md). The new database schema requires a pre-upgrade backup for downgrade.

### Explore with sample data

```sh
docker compose --profile demo up -d --build --wait demo
```

Use [127.0.0.1:8801](http://127.0.0.1:8801) in a separate browser profile. For remote access change both tunnel ports to 8801. Demo grants automatic administrative access to a separate synthetic database, rejects ingestion and disables real credential creation. Keep it private.

Open **Detection feed**, select the Word and PowerShell example, then inspect the process tree, host timeline, original JSON and analyst comment. Choose **MITRE ATT&CK** to compare rule mappings, enabled policies and observed activity. All screenshots here use the isolated demo.

![Detection feed showing analyst ownership and triage status](docs/screenshots/alerts.png)

## Connect one Windows machine

![Guided Windows kit and a pending request in a disposable test console](docs/screenshots/guided-enrollment.png)

1. Choose **Enroll sensor → Download Windows kit** in the trusted admin console. Transfer the reusable ZIP to the Windows x64 test VM through a trusted channel.
2. Choose **Extract All**, then double-click **Panoptic-Enroll.exe** and approve elevation. Verify the portal and any Caddy root fingerprint against the trusted console.
3. Match the hostname and request number in **Sensor enrollment**. Enter the eight-digit code shown on Windows, select a group if needed and click **Approve**. Leave setup open for the official Fibratus install. Choose managed rules on Windows for ongoing health reports and updates.
4. Check **Sensor health** and **Endpoint rules** before expecting traffic. Try the [Notepad walkthrough](docs/ENROLLMENT.md#verify-a-real-detection) and inspect **Telemetry**. No Elastic setup is needed.

Token deployment and existing-host adoption remain under **Advanced · Tokens & adoption**. The [Falcon research notes](docs/FALCON_RESEARCH.md) explain the separation of service reports and traffic, and outline future investigation improvements.

Read [setup and recovery](docs/ENROLLMENT.md) first. The helper is unsigned. Stock Fibratus includes response actions. Review the defaults in an isolated VM before broader use.

**Mode matters.** Detection mode receives matched system events with rule metadata. These can differ from local alerts. Raw forwarding disables local rule evaluation in that instance. Use raw mode only on a separate isolated lab host. Quiet traffic does not prove sensor health. Failed HTTP deliveries may be lost.

## Work with a device

Open **All endpoints** or press **Ctrl+K** / **Cmd+K** to find a host. Review its detections, activity, rules, policies, health and history in [one device page](docs/ENDPOINT_MANAGEMENT.md). Use the arrows to compare adjacent hosts and the back link to return to the filtered inventory.

![Device overview in the synthetic demo](docs/screenshots/endpoint-overview.png)

## Deploy policies and follow activity

- **Stock Fibratus 3.1.1** supports [managed enrollment](docs/ENROLLMENT.md) through an opt-in Windows task. Choose a host or group in **Endpoint rules** to compare the 134 defaults with reported settings and deploy eligible detections. [Manual ZIP exports](docs/POLICIES.md) remain available.
- **Optional Windows lab build** adds [automatic deployment](docs/DEPLOYMENTS.md) inside Fibratus. [Build and opt in locally](native/README.md), then use **Deployments** to follow, pin, roll back or clear up to 64 alert-only process rules. Compare the selected revision, sensor report, heartbeat and history. Keep local rules enabled. Live Windows capture remains unverified.
- **[Live activity](docs/LIVE_INVESTIGATION.md)** follows incoming records, filters by host and process, and prepares an audited reference for a human analyst to review in Kibana or Microsoft Defender. Panoptic has no interactive response shell or host containment controls.
- **[Investigation sessions](docs/INVESTIGATIONS.md)** let analysts review a single endpoint for 15, 30 or 60 minutes. Pin retained events, record notes and download an audited JSON summary.

![Investigation session with synthetic activity, pin history and analyst notes](docs/screenshots/investigation-session.png)

![Synthetic deployment status with desired and reported revisions](docs/screenshots/deployments.png)

![Live investigation with synthetic detections and process events](docs/screenshots/live.png)

## How the system fits together

```mermaid
flowchart LR
    F[Windows Fibratus] -->|Local detection| L[Local alert senders]
    F -->|HTTPS JSON batches| P[Private reverse proxy]
    C[Console browser] -->|HTTPS| P
    P -->|Loopback| A[Panoptic]
    A --> V[(Local SQLite volume)]
    I[SIEM collector] -->|Scoped polling| P
    I --> S[Elastic or Splunk]
```

- **Operations** includes time-range drill-downs, group and policy assignments, traffic history, sensor health explanations, configurable inventory columns and CSV exports.
- **Investigation** includes triage, bulk updates, notes, parent-child relationships, saved searches, raw evidence and JSON export. Search across retained telemetry for indicators and hashes. No remote execution or file access.
- **Detection engineering** includes YAML validation, draft and published revisions, comparison, rollback and ZIP export. Review policies before publication. Published assignments do not establish successful rule loading.
- **Integrations** use scoped read-only keys with stable cursor polling. Start with [Elastic Security](docs/ELASTIC_INTEGRATION.md), [Splunk HEC](docs/SPLUNK_INTEGRATION.md) or the [REST API](docs/API.md). Interactive documentation is available after sign-in at `/api/docs`.
- **Administration** includes local roles, audit, credential rotation and automatic retention. Defaults keep detections for 90 days and raw events for 7 days. Size storage before enabling raw collection.

![MITRE Enterprise ATT&CK matrix with synthetic observations and policy mappings](docs/screenshots/coverage.png)

## Operator guides

| Task | Guides |
| --- | --- |
| Deploy | [Quickstart](docs/QUICKSTART.md) · [Installation and TLS](docs/INSTALLATION.md) · [Direct HTTPS access](docs/PORTAL_ACCESS.md) · [Onboarding](docs/ENDPOINT_ONBOARDING.md) |
| Manage | [Rules](docs/DETECTION_RULES.md) · [Policies](docs/POLICIES.md) · [Deployments](docs/DEPLOYMENTS.md) · [Sensor health](docs/SENSOR_HEALTH.md) · [Live activity](docs/LIVE_INVESTIGATION.md) |
| Maintain | [Backup and restore](docs/BACKUP_RESTORE.md) · [Upgrading and uninstall](docs/UPGRADING.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Understand | [Architecture](docs/ARCHITECTURE.md) · [Security](docs/SECURITY_ARCHITECTURE.md) · [Limitations](docs/LIMITATIONS.md) · [Roadmap](docs/ROADMAP.md) |

## Local development

Use Python 3.12 and Node 24. Run from the repository root.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
(cd web && npm ci --ignore-scripts && npm run build)
python -m pytest -q
PANOPTIC_DEMO=1 PANOPTIC_DATA=./data/demo python -m uvicorn server.main:app --host 127.0.0.1 --port 8801 --no-access-log
```

See [Contributing](CONTRIBUTING.md) for live development, checks and fixtures, [Progress](PROGRESS.md) for verification history, and [Security](SECURITY.md) for private reporting.

Panoptic is an independent project licensed under [Apache 2.0](LICENSE). The helper obtains Fibratus directly from its publisher. [Catalog attribution](docs/ENROLLMENT.md#build-and-provenance) covers derived metadata and checksums. The bundled MITRE ATT&CK derivative has its [own license and attribution](server/ATTACK-LICENSE.txt).

The frontend build produces dependency notices at `/third-party-licenses.txt`, the Inter font license at `/inter-license.txt`, and Swagger UI notices under `/api/assets/`. Retain these and the licenses supplied with dependencies when redistributing.
