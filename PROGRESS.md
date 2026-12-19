# Development record

## Current state

The initial implementation is on `codex/panoptic-initial-development`. The repository was empty at inspection. The authorized base on `main` contains only the initial plan. No merge, image publication or release is part of this build.

| Milestone | Evidence |
| --- | --- |
| Foundation | Single FastAPI process, SQLite WAL, versioned startup migrations, retention, bootstrapped Argon2id login, backend roles, scoped keys and audit. |
| Sensor contract | [Source matrix](docs/FIBRATUS_ARCHITECTURE.md) pinned to v3.1.1 commit `c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6`. Generated fragments use Basic credentials over HTTPS to avoid startup logging of header secrets. |
| Daily workflows | Inventory, host groups, activity, dashboard, evidence, notes, assignment, triage, event filters and historical process relationships. |
| Detection engineering | Restricted YAML authoring and import, immutable revisions, draft, publication, comparison, rollback, policy export and Enterprise ATT&CK 16.1 mappings. |
| Integration and deployment | Loopback Compose, isolated demo profile, non-root image, private HTTPS guide, snapshot recovery, OpenAPI, Elastic and Splunk examples. |

## Verification

- **77 tests passed** with Python 3.12 and `FIBRATUS_SOURCE` set to the pinned checkout. The FastAPI test client emitted a Starlette deprecation warning about httpx. Track conversion to the recommended test transport before upgrading. Ruff formatting and lint checks passed.
- Both generated configuration modes validated against the pinned Draft 7 schema as fragments and after merging into stock YAML. The upstream rule import exercise accepted 84 files and rejected 50 with response actions. These are static checks.
- The Node 24 TypeScript/Vite production build and Prettier checks passed. Chromium exercised the first-run wizard, login, enrollment, YAML download, gzip ingestion, filtering, triage, notes, rule editing and publication, policy changes and interactive API documentation. Reviewed desktop and mobile layouts, corrected table wrapping, captured synthetic screenshots and checked all 18 guides.
- Local Compose verified production and demo startup, separate data, initial setup, snapshot, empty-storage restore and login after container recreation. The managed test environment needed a temporary CA mount for package downloads. GitHub Actions also built the repository Dockerfile and ran the smoke test without that override. [CI verification](https://github.com/arhodges20/Panoptic-Fibratus/actions/runs/50508207906) includes backend, browser, style and containers.
- Filebeat 9.2.3 ran the CEL program against a synthetic HTTP fixture and advanced its cursor. A local Elasticsearch 9.2.3 launch failed because the kernel lacks `/proc/self/coredump_filter`. A disposable Elasticsearch 8.17.3 instance succeeded with HTTPS and security enabled. Sent 51 synthetic events through Panoptic using HTTPS Basic and gzip, polled with an alerts-only key, delivered over HTTPS in two pages and replayed. The data stream retained 51 records. Installed and simulated the documented ingest pipeline. A fresh dynamic stream needed `auto_configure` alongside `create_doc`. Updated the guide.
- Splunk HEC response handling has simulated tests only. No live Splunk or Fleet deployment was available.

## Remaining work

Start with the [Windows verification checklist](docs/FIBRATUS_ARCHITECTURE.md#windows-validation-still-required). This Linux session cannot confirm MSI installation, condition compilation, runtime alert metadata, local queue behavior through an outage or deployment state. Keep private homelab testing separate from production. The [limitations](docs/LIMITATIONS.md) and [roadmap](docs/ROADMAP.md) cover storage, health, delivery, authentication and scale work.
