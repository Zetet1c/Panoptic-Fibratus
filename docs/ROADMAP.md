# Next milestones

1. Test the MSI on clean Windows 11 and an existing deployment. Record live, sanitized fixtures with approval. Compare local alerts against HTTP output for single events, sequences and multiple rules. Measure queue loss and service behavior through network failures and restarts.
   Repeat with the [optional build](../native/README.md). Check delivery, offline restart, pinning, failed updates and clearing against live ETW before considering a signed distribution.
2. Exercise Elastic Agent and Kibana with certificate rotation, data stream rollover and late events. Test a real Splunk HEC endpoint and indexer acknowledgments. Add independent alerting on collector lag.
3. Benchmark disk growth, raw-ingestion bursts, query latency and retention cleanup on a 2–4 core VM. Add capacity alerts, per-source quotas, stronger audit exports and indexed investigation search.
4. Coordinate the [optional upstream alert and status interface](FIBRATUS_ARCHITECTURE.md#minimal-optional-upstream-change). Evaluate independently signed policy bundles and hardware-backed identity for stronger assurance than the current sensor reports. Keep local detection independent of server availability.
5. Evaluate OIDC with MFA, granular host access and collaboration on saved investigations. Evaluate the manual [analyst handoff](LIVE_INVESTIGATION.md) with operator feedback and preserve the external product's separate authorization and audit controls.
