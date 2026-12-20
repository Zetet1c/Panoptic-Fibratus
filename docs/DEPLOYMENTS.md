# Deploying process detections

Using the official MSI with token enrollment? Choose [Endpoint rules](ENROLLMENT.md) for managed updates. This guide describes the separate optional native build.

The **Deployments** page compares the policy Panoptic intends to deliver with the last report from a Windows sensor. Use the stock installation for [reviewed ZIP deployment](POLICIES.md#apply-manually-on-windows-11). Automatic delivery requires the [optional Windows build](../native/README.md) and a local administrator's opt-in. The stock MSI has no matching synchronization facility. Selecting a stock host leaves delivery pending indefinitely.

## Set up one test host

1. Back up the server before upgrading. Startup migrates SQLite from version 1 to 2 and leaves existing enrollments on manual delivery. Use the [private HTTPS guide](INSTALLATION.md#private-https). Allow outbound POST from the test host to both `/api/v1/ingest` and `/api/v1/sensor/sync`. Protect both paths and preserve Authorization. Keep the management UI private.
2. [Enroll](ENDPOINT_ONBOARDING.md) the actual Windows hostname in **Detections** mode. Use a unique enrollment for each machine. Follow the [Windows build and opt-in instructions](../native/README.md) on an isolated VM. Check for a management heartbeat in **Deployments** before enabling delivery. The same Fibratus process handles local and managed rules. It opens no new listening port.
3. In **Detection rules**, publish the example below with a fresh UUID if necessary. Avoid duplicating a local rule. In **Detection policies**, publish a policy containing that revision. Assign it to the test host or its group. A host override takes priority.
4. As an administrator open **Deployments**, select the host and choose **Configure delivery**. Review the targets and choose **Follow latest published revision**. Wait for **Current**. The sensor checks at startup and about every minute. The page refreshes every 30 seconds.
5. Start a fresh Notepad process. Check the local alert sender and the detection feed. Inspect the event metadata for `panoptic.rule.id`. A local match takes precedence. Verify existing local rules independently. Only then expand to additional hosts using group filters and explicit selection.

```yaml
name: Editor opened
id: b1d80949-0b0c-4297-aef1-5ee6f7df379a
version: 1.0.0
min-engine-version: 3.1.1
severity: low
condition: evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
```

## What changes on publication

A policy references exact rule revisions. Publishing a rule alone leaves existing policies unchanged. Publishing or restoring an eligible policy changes what followers receive on the next poll. Reassigning a host or changing its group policy can also change that target. Newly enrolled group members start on manual delivery. Use **Pin or roll back to a published revision** for a pilot or a controlled rollout. Pins apply to one policy identity and version. Reassignment of a pinned host to another policy blocks updates until an administrator reviews the choice.

The managed subset contains 1–64 enabled rules. Disabled entries are skipped. The condition must begin with `evt.name = 'CreateProcess'` or `evt.name = 'TerminateProcess'` followed by one to seven predicates joined with ` and `. Use the exact spacing shown. Supported fields are `ps.name`, `ps.parent.name`, `ps.exe` and `ps.cmdline`. Operators are `=`, `~=`, `contains` and `icontains`. Single-quoted literals use 1–120 ASCII letters, digits, spaces or characters from `._:/@+,-`. See [client validation](../native/client/client.go) for metadata limits.

Only UUID, name, condition, severity (default medium), tactic and technique travel with each rule. The sensor uses a fixed alert message. The subset excludes actions, scripts, macros, sequences, output templates, executable updates and system settings. The first managed match in ascending Panoptic rule ID order wins after local rules. A broad condition can increase alert volume. Review changes with the detection engineers who can publish to following hosts.

## Understand each state

| State | Meaning and next check |
| --- | --- |
| Manual | Automatic delivery has never been requested. Review the local installation. |
| Pending | Waiting for a matching report. Check build, marker, hostname, credential, certificate trust and proxy routes. |
| Current | The sensor reported the requested SHA-256 digest after Panoptic offered it. Confirm actual alert behavior with a local test. |
| Failed | The sensor rejected the candidate. Check native compilation, event exclusions or cache directory permissions. The client retries. |
| Blocked | The assignment is missing, unsupported or incompatible with a pin. Correct the policy or select a working revision. |
| Stale | A previous management heartbeat is over five minutes old. Check connectivity and the local process. |
| Cleared | The sensor reported the empty managed set. Local rules remain in effect. |

Open a hostname to compare desired and reported revisions and digests and review the last 50 history entries. A report is a claim made with the enrollment credential. It cannot attest system integrity or prove events are arriving. Check [traffic separately](SENSOR_HEALTH.md). The demo contains static synthetic reports which age over time.

## Recover or turn off delivery

- To roll back, pin the last known working publication and verify the reported digest. Following again resumes automatic updates. A failed or blocked update leaves the previous set active.
- To remove the managed set, choose **Disable delivery and clear managed rules**, then **Request clear**. Wait for **Cleared**. Removing a group assignment, rotating a credential or shutting down the server cannot clear an offline host.
- The cache persists across restarts and can remain active indefinitely offline. Secure the configuration directory and cache. For a local exit stop the lab process, remove the marker, archive the cache securely and restart the original configuration. Follow the [local recovery steps](../native/README.md) before reusing an enrollment or restoring a server backup.
