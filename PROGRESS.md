# Development record

## Current state

The v0.2.0-rc.3 console adds [device views and navigation](docs/ENDPOINT_MANAGEMENT.md) on `codex/endpoint-workspace`. Browser checks cover all seven views, host switching, retained list filters and preferences, keyboard search and mobile navigation. The console still packages the verified rc.2 Windows helper. Existing deployments can retain their sensors and volumes.

## Earlier work

The v0.2.0-rc.2 branch adds [guided Windows pairing](docs/ENROLLMENT.md) and [Falcon workflow research](docs/FALCON_RESEARCH.md). The HTTPS contract exercises a quiet managed sensor after code approval. Confirm elevation, machine trust, the real service and the scheduled task on a fresh VM.

The initial implementation was merged into `main` in pull request #1. The direct HTTPS portal and investigation sessions were developed separately on `codex/investigation-sessions`, starting from merge commit `813f6d5`. The merged baseline is tagged v0.1.0. The codex/endpoint-enrollment branch adds the setup wizard, stock enrollment and endpoint rules for v0.2.0-rc.1. Windows CI checks the extracted signed MSI and CLI. Live service and task testing is outstanding.

| Milestone | Evidence |
| --- | --- |
| Foundation | Single FastAPI process, SQLite WAL, versioned startup migrations, retention, bootstrapped Argon2id login, backend roles, scoped keys and audit. |
| Sensor contract | [Source matrix](docs/FIBRATUS_ARCHITECTURE.md) pinned to v3.1.1 commit `c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6`. Generated fragments use Basic credentials over HTTPS to avoid startup logging of header secrets. |
| Daily workflows | Inventory, host groups, activity, dashboard, evidence, notes, assignment, triage, event filters and historical process relationships. |
| Detection engineering | Restricted YAML authoring and import, immutable revisions, draft, publication, comparison, rollback, policy export and Enterprise ATT&CK 16.1 mappings. |
| Integration and deployment | Loopback Compose, isolated demo profile, non-root image, private HTTPS guide, snapshot recovery, OpenAPI, Elastic and Splunk examples. |
| Managed deployment | [Deployment console](docs/DEPLOYMENTS.md) compares published and reported revisions. The [optional client](native/README.md) uses existing Fibratus event capture and alert senders. Stock installations stay manual. |
| Live investigation | [Activity feed and handoff](docs/LIVE_INVESTIGATION.md) page through accepted records. External review needs an operator. There is no remote command facility. |

## Private browser access and investigation sessions

- [Direct HTTPS](docs/PORTAL_ACCESS.md) keeps the operator UI behind a source allowlist. Sensor-only clients have two allowed POST paths. Existing installations keep loopback until the override is enabled. The documented IP and DNS examples resolved to the intended Compose services and origins.
- [Portal checks](https://github.com/arhodges20/Panoptic-Fibratus/actions/runs/50563776635) passed in a disposable Compose project. Tests used a private Docker network, verified TLS, Secure login cookies, persistent CA identity, and denied console access to a sensor-only client. The local Docker retry ran out of disk space during recreation. Actual LAN routing, firewall and workstation trust require verification at installation.
- Schema 3 adds [investigation sessions](docs/INVESTIGATIONS.md). Tests exercise migration from versions 1 and 2, role and host isolation, receipt-time queries, action limits, export privacy and expiration. Chromium covered starting from live activity, querying alerts, pinning, notes, ending and downloading a report. The [synthetic session](docs/screenshots/investigation-session.png) was inspected at desktop and mobile widths.

## Verification

- **110 tests passed** with Python 3.12 and `FIBRATUS_SOURCE` set to the pinned checkout. The FastAPI test client emitted a Starlette deprecation warning about httpx. Track conversion to the recommended test transport before upgrading. Ruff formatting and lint checks passed.
- Both generated configuration modes validated against the pinned Draft 7 schema as fragments and after merging into stock YAML. The upstream rule import exercise accepted 84 files and rejected 50 with response actions. These are static checks.
- The Node 24 TypeScript/Vite production build and Prettier checks passed. Chromium exercised the first-run wizard, login, enrollment, YAML download, gzip ingestion, filtering, triage, notes, rule editing and publication, policy changes and interactive API documentation. Reviewed desktop and mobile layouts, corrected table wrapping, captured synthetic screenshots and checked the guides. The follow-up added live record inspection and follow, pin and clear requests to the automated browser flow. [Deployments](docs/screenshots/deployments.png) and [live activity](docs/screenshots/live.png) were also checked at 390 and 1440 pixels wide.
- Local Compose verified production and demo startup, separate data, initial setup, snapshot, empty-storage restore and login after container recreation. The managed test environment needed a temporary CA mount for package downloads. GitHub Actions also built the repository Dockerfile and ran the smoke test without that override. [CI verification](https://github.com/arhodges20/Panoptic-Fibratus/actions/runs/50508207906) includes backend, browser, style and containers.
- Filebeat 9.2.3 ran the CEL program against a synthetic HTTP fixture and advanced its cursor. A local Elasticsearch 9.2.3 launch failed because the kernel lacks `/proc/self/coredump_filter`. A disposable Elasticsearch 8.17.3 instance succeeded with HTTPS and security enabled. Sent 51 synthetic events through Panoptic using HTTPS Basic and gzip, polled with an alerts-only key, delivered over HTTPS in two pages and replayed. The data stream retained 51 records. Installed and simulated the documented ingest pipeline. A fresh dynamic stream needed `auto_configure` alongside `create_doc`. Updated the guide.
- Splunk HEC response handling has simulated tests only. No live Splunk or Fleet deployment was available.

## Managed delivery verification

- [Windows CI](https://github.com/arhodges20/Panoptic-Fibratus/actions/runs/50539281563) applied the patch to the pinned checkout, passed native client and listener tests with synthetic process events, and built the unsigned executable. The first attempt exposed a line ending mismatch. The checkout now preserves LF for the patch and upstream Go sources.
- [Server and console CI](https://github.com/arhodges20/Panoptic-Fibratus/actions/runs/50539281621) passed backend, style, browser, container and HTTPS contract checks. The loopback contract drives a real Go client against FastAPI with a temporary certificate and a simulated activation callback. The native compiler and listener are tested separately on Windows.
- Migration from schema 1 preserves inventory and starts hosts in manual mode. Tests cover credential rotation, host binding, role checks, publishing, rollback, clear, rejected candidates, stale reports, cursor handling and destination restrictions.

## Remaining work

Start with the [Windows verification checklist](docs/FIBRATUS_ARCHITECTURE.md#windows-validation-still-required). Live MSI installation, ETW capture, real alert delivery, offline recovery and end-to-end activation on a Windows host remain unverified. Keep private homelab testing separate from production. The [limitations](docs/LIMITATIONS.md) and [roadmap](docs/ROADMAP.md) cover storage, health, delivery, authentication and scale work.
