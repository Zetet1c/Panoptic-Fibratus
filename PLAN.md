# Panoptic development plan

The first milestone is a self-hosted defensive console for Fibratus. Keep Windows instrumentation and rule execution in the native sensor. Preserve local detection by default. Separate configuration intent, observed activity and verified deployment evidence.

- [x] Inspect the pinned upstream release, including detection and forwarding behavior.
- [x] Ship a loopback-only Compose deployment with durable migrations, one-time setup, role checks, retention and audit.
- [x] Verify authenticated ingestion, source isolation, inventory, dashboard and triage.
- [x] Build alert-only rules, policy exports, onboarding and group assignments.
- [x] Exercise cursor polling, Elastic mapping, synthetic demo and investigations.
- [x] Review the rendered console, exercise the API and database, run container checks, and record results and limitations.
- [ ] Validate live Windows 11 service behavior, Elastic Fleet and Splunk HEC on independent deployments.

See PROGRESS.md in the implementation branch for evidence and remaining work.
