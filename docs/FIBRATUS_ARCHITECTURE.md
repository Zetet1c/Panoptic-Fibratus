# Fibratus compatibility review

Panoptic targets [Fibratus v3.1.1](https://github.com/rabbitstack/fibratus/releases/tag/v3.1.1), commit [c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6](https://github.com/rabbitstack/fibratus/tree/c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6). The release notes describe a Go dependency hotfix. Review the current release notes before deployment. The [official documentation](https://fibratus.io/docs) links to [the current site](https://docs.fibratus.io/). The versioned [installation guide](https://github.com/rabbitstack/fibratus/blob/v3.1.1/docs/setup/installation.md), [CLI reference](https://github.com/rabbitstack/fibratus/blob/v3.1.1/docs/cli.md), [HTTP guide](https://github.com/rabbitstack/fibratus/blob/v3.1.1/docs/telemetry/outputs/http.md), [alert guide](https://github.com/rabbitstack/fibratus/blob/v3.1.1/docs/rules/actions/alert.md), schema, sample configuration and code below define this integration.

**Choose detection mode for normal use.** In the pinned source, a local rule match produces a local alert and can separately enqueue a marked system event for the HTTP output. This allows useful central visibility while keeping the rule engine active. The count of marked events can differ from the count of local alerts. Full raw forwarding and local runtime rules are mutually exclusive in the standard process.

```mermaid
flowchart LR
    A[ETW] --> B[Fibratus event source]
    B -->|detection mode| C[Local rule engine]
    C --> D[Local alert senders]
    C -->|matching event with rule metadata| E[Event queue]
    B -->|forward mode only| E
    E --> F[In-memory aggregator]
    F -->|HTTPS JSON batch| G[Panoptic ingest]
    G --> H[(Panoptic database)]
```

## Optional integration outside stock Fibratus

The matrix below describes upstream 3.1.1. The [optional overlay](../native/README.md) adds a listener after local rules, a client that polls over HTTPS and a cache of the last validated rule set. It uses native filters, the event queue and existing alert senders. The [bootstrap patch](../native/bootstrap.patch) is applied to a separate pinned checkout. The stock URL loader has no authenticated polling, hot replacement or activation report. The overlay adds those capabilities for a narrow process-rule subset without changing upstream or running a second service. Windows CI exercises synthetic events and compilation. Live ETW, performance, sender behavior and recovery still need lab verification.

## Compatibility matrix

**Source** means code and documentation reviewed at the stated tag. **Schema** means local validation against that checkout's Draft 7 JSON Schema, including a merge into stock YAML. **Fixture** means Python tests using synthetic input modeled on the pinned marshaller. None of these verify Windows service behavior. The tested version column identifies the source under review, not a binary test.

| Capability | Native support | Upstream source | Panoptic approach | Limitations | Tested version | Verification status |
|---|---|---|---|---|---|---|
| Detection vs forwarding | `forward: false` allows runtime rule registration. `true` forces queuing and skips rule engine and alert senders. | [Bootstrap](https://github.com/rabbitstack/fibratus/blob/v3.1.1/internal/bootstrap/bootstrap.go#L148), [consumer](https://github.com/rabbitstack/fibratus/blob/v3.1.1/internal/etw/consumer.go#L58), [alertsenders](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/alertsender.go#L39) | Detection by default. Separate raw lab selection. | Single instance. No combined all-events and runtime-rule mode. | 3.1.1 | Source, schema |
| Detection events | Engine adds `rule.name` and rule labels, returns match state to queue | [ProcessEvent and appendMatch](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/rules/engine.go#L223), [queue](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/event/queue.go#L129) | Treat `meta["rule.name"]` as a reported match. Use explicit severity and ATT&CK labels. | Only one value per metadata key. Multiple matches can overwrite labels. Sequence context can be incomplete. Empty rule sets can enqueue unmarked events. | 3.1.1 | Source, fixture |
| Local alerts | Event Log, mail, Slack, system tray. Event Log pretty or JSON insertion string, Application channel. | [Event Log sender](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/alertsender/eventlog/eventlog.go#L68), [alert serialization](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/alertsender/alert.go#L169) | Leave existing senders active. | No native HTTP alert sender. Local JSON includes title, severity and event context. Rule ID can recur and the short Event Log code can collide. No Event Log import or YARA alert parity. | 3.1.1 | Source |
| HTTP and HTTPS | POST or PUT, custom headers, Basic auth, JSON, optional gzip | [HTTP output](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/outputs/http/http.go), [output selection](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/output.go) | POST one HTTPS endpoint with gzip and per-source Basic password. | Only one output type active. Multiple URLs distribute batches among workers. Stock key is `output.http` despite plural wording in docs. | 3.1.1 | Source, schema |
| Secret handling | Config printer masks password keys. Startup logs formatted settings. | [Printer](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/print.go), [startup](https://github.com/rabbitstack/fibratus/blob/v3.1.1/internal/bootstrap/bootstrap.go#L191) | Use `username: panoptic` and a unique token as `password` over TLS. | Custom headers can appear in logs. Config and backups contain cleartext secrets. Protect ACLs. | 3.1.1 | Source, fixture |
| TLS | HTTPS with system trust. Schema also lists CA, certificate, key and verification options. | [HTTP config](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/outputs/http/config.go), [decoder](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/decoder.go), [TLS builder](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/util/tls/tls.go) | Require a certificate trusted by Windows with the correct DNS name. | Embedded TLS settings have no explicit flattening in the decoder. The client certificate branch checks for an empty key path. File-based CA and mutual TLS are unverified and omitted. | 3.1.1 | Source |
| Wire format | JSON array of event objects with RFC 3339 timestamps, `host`, `params`, `meta` and optional `ps` | [Batch](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/event/batch.go), [event](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/event/marshaller_windows.go#L431), [host](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/util/hostname/hostname_windows.go) | Validate batch of 1–1000. Normalize to UTC and preserve parsed evidence. | Physical DNS FQDN preferred. Indexed time has microsecond precision. Process state may be missing. | 3.1.1 | Source, fixture |
| Reliability | Timed memory batches. HTTP requires 2xx. Failed publishes increment counters and log a warning. | [Aggregator](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/aggregator/aggregator.go), [worker](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/aggregator/worker.go) | Keep local rules and alerting, use a short timeout and deduplicate received data. | Connection backoff does not retry a failed HTTP publish. No durable replay. Large batches, outages or rejection can lose events. Slow requests can back up the queue. | 3.1.1 | Source |
| YAML and reload | Viper, YAML or JSON, env and CLI overrides, startup validation | [Stock file](https://github.com/rabbitstack/fibratus/blob/v3.1.1/configs/fibratus.yml), [schema](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/config.schema.json), [bootstrap](https://github.com/rabbitstack/fibratus/blob/v3.1.1/internal/bootstrap/config.go) | Merge reviewed YAML into a backup-protected file, validate, restart locally. | No verified live reload, remote write or deployment acknowledgment. | 3.1.1 | Source, schema |
| Rule validation | One YAML rule per file, schema, Go templates, macro and expression compilation | [Loader](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/filters.go#L396), [compiler](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/rules/compiler.go), [CLI validation](https://github.com/rabbitstack/fibratus/blob/v3.1.1/cmd/fibratus/app/rules/validate.go) | Restrict authoring to alert-only YAML. Run `fibratus rules validate` on Windows. | Server validation cannot establish native condition or macro compatibility. Duplicate UUIDs fail loading. | 3.1.1 | Source |
| Remote rules | `filters.rules.from-urls` fetches each rule with HTTP GET during load | [FromURLs](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/filters.go#L428) | Export rules, review and deploy local files. | Load errors propagate. No configured auth headers, cached fallback or refresh in this path. URL is logged. Avoid credentials in URLs. | 3.1.1 | Source |
| Health and management | Local `fibratus stats`, `/debug/vars`, `/config`, profiling, named pipe or TCP | [Routes](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/api/server.go), [transport](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/api/server_windows.go) | Observe authenticated traffic and rejection times. Keep the sensor API private. | No HTTP heartbeat, authenticated management channel, or proof of effective rule state. Do not expose diagnostics on the LAN. | 3.1.1 | Source |
| Response and recovery | Explicit kill and Windows Filtering Platform isolation actions. Dynamic WFP session. | [Actions](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/rules/engine.go#L278), [isolation](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/rules/action/isolate_windows.go) | Reject response actions in managed rules. No remote controls. | No supported remote recovery API found. Existing local policies remain the operator's responsibility. | 3.1.1 | Source |
| Licensing | Apache License 2.0 | [License](https://github.com/rabbitstack/fibratus/blob/v3.1.1/LICENSE.MD) | Install separately from the official release. No binary or stock rule pack bundled. | Redistributors must include the license, preserve applicable notices and attribution, identify changed files and honor any NOTICE and dependency terms. | 3.1.1 | Source |

## Reproduce the configuration check

Run from Panoptic in a development Python virtual environment. The optional environment variable also exercises both merge scenarios in the contract tests.

```sh
git clone --depth 1 --branch v3.1.1 https://github.com/rabbitstack/fibratus.git ../fibratus
test "$(git -C ../fibratus rev-parse HEAD)" = c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6
python -m pip install -r requirements-dev.txt jsonschema==4.26.0
FIBRATUS_SOURCE=../fibratus python -m pytest -q tests/test_fibratus.py
```

## Windows validation still required

Run [the onboarding test](FIBRATUS_SETUP.md) on a disposable Windows 11 VM with the signed MSI. Compare the local Event Log, received metadata, compression and certificate validation. Check one event, multiple matches, a sequence, a quiet period, collector outage, recovery and restart with the collector unavailable. Confirm native validation and config masking, review counters for dropped batches and establish safe volume limits on representative hardware. Use a separate isolated lab for raw forwarding.

## Minimal optional upstream change

An opt-in HTTPS **alert sender** could serialize the existing Alert object with a per-occurrence ID, host, UTC time, engine version and optional rule digest. A bounded disk queue with backoff, credential redaction and explicit drop counters would let local processing continue independently. A separate opt-in status message could report the last successful compile, rule digests and delivery counters. Keep remote execution out of both interfaces. This proposal is outside today's implementation.
