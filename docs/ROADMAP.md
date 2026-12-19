# Next milestones

1. Test the MSI on clean Windows 11 and an existing deployment. Record live, sanitized fixtures with approval. Compare local alerts against HTTP output for single events, sequences and multiple rules. Measure queue loss and service behavior through network failures and restarts.
2. Exercise Elastic Agent and Kibana with certificate rotation, data stream rollover and late events. Test a real Splunk HEC endpoint and indexer acknowledgments. Add independent alerting on collector lag.
3. Benchmark disk growth, raw-ingestion bursts, query latency and retention cleanup on a 2–4 core VM. Add capacity alerts, per-source quotas, stronger audit exports and indexed investigation search.
4. Coordinate the [optional upstream alert and status interface](FIBRATUS_ARCHITECTURE.md#minimal-optional-upstream-change). Require verifiable rule digests before showing observed deployment state. Keep local detection independent of server availability.
5. Evaluate OIDC with MFA, granular host access and server-side saved investigations. Any future case handoff to an established incident response product should preserve the operator's identity, approvals and that product's authorization and audit controls. Keep this console read-only toward endpoints.
