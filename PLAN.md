# Panoptic development plan

The first milestone is a self-hosted defensive console for Fibratus. Keep Windows instrumentation and rule execution in the native sensor. Preserve local detection by default. Separate configuration intent, observed activity and verified deployment evidence.

- [x] Inspect the pinned upstream release, including detection and forwarding behavior.
- [x] Ship a loopback-only Compose deployment with durable migrations, one-time setup, role checks, retention and audit.
- [x] Verify authenticated ingestion, source isolation, inventory, dashboard and triage.
- [x] Build alert-only rules, policy exports, onboarding and group assignments.
- [x] Exercise cursor polling, Elastic mapping, synthetic demo and investigations.
- [x] Review the rendered console, exercise the API and database, run container checks, and record results and limitations.
- [ ] Validate live Windows 11 service behavior, Elastic Fleet and Splunk HEC on independent deployments.

## Managed policy and investigation follow-up

- [x] Keep the stock export workflow and add a pinned, opt-in build inside Fibratus for alert-only process rules.
- [x] Resolve published assignments, stage and validate updates, retain a local cache and distinguish offers from sensor reports.
- [x] Provide per-endpoint rollout, pinning, rollback, clearing, history and heartbeat visibility.
- [x] Follow incoming activity and prepare audited analyst references for existing external tools.
- [x] Verify the HTTPS contract, Windows compilation, synthetic native events, migration, access controls and browser workflows.
- [ ] Verify live ETW, certificate trust, offline behavior and actual sender delivery on a dedicated Windows 11 lab VM.

## Private access and investigation sessions

- [x] Provide an optional direct HTTPS portal for approved workstations and sensor-only routes.
- [x] Add time-limited analyst sessions using retained evidence with activity queries, notes, pins, audit and export.
- [x] Exercise schema 1 and 2 upgrades, record retention, role boundaries and the complete analyst workflow.
- [ ] Verify browser trust and source addresses on the operator’s actual LAN or VPN.

See PROGRESS.md in the implementation branch for evidence and remaining work.
