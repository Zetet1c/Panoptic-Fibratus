# Panoptic development plan

The first milestone is a self-hosted defensive console for Fibratus. Keep Windows instrumentation and rule execution in the native sensor. Preserve local detection by default. Separate configuration intent, observed activity and verified deployment evidence.

- [ ] Inspect the pinned upstream release, including detection and forwarding behavior.
- [ ] Ship a loopback-only Compose deployment with durable migrations, one-time setup, role checks, retention and audit.
- [ ] Verify authenticated ingestion, source isolation, inventory, dashboard and triage.
- [ ] Build alert-only rules, policy exports, onboarding and group assignments.
- [ ] Exercise cursor polling, Elastic mapping, synthetic demo and investigations.
- [ ] Review the rendered console, exercise the API and database, run container checks, and record results and limitations.
- [ ] Validate on Windows 11 and an independent Elastic deployment when those environments are available.

See PROGRESS.md in the implementation branch for evidence and remaining work.
