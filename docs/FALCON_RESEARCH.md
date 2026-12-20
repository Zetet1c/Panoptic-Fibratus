# What Panoptic can learn from Falcon

The first test of enrollment should be possible on a quiet machine. A second test should establish that a real rule match reached the console. Mixing those two checks left the operator in our lab looking at a running service, a blank “Last seen” field and an empty feed.

This review uses public CrowdStrike material. The trial screen illustrates onboarding. Historical product screenshots illustrate workflows that can vary by product version, license and permissions. Developer references describe data available through APIs. I did not have access to a licensed tenant. The Windows kit, eight-digit approval and five-minute task are Panoptic design choices.

## From first install to a useful dashboard

| Public evidence | What the operator can learn | Panoptic decision in rc.2 |
| --- | --- | --- |
| [Trial guide](https://www.crowdstrike.com/en-us/free-trial-guide/) and [main view image](https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/images/screenshots/free-trial-faq-screenshot.png) | The summary puts status text and a prominent shield above separate device, sensor and detection counts. A successful install has visible feedback even before an alert. | The dashboard leads to Windows setup. The endpoint card distinguishes service reports from traffic. A fresh report of a running Windows service has a narrower meaning than protection. |
| [Sensor downloads](https://developer.crowdstrike.com/api-reference/collections/sensor-download/) and [installation tokens](https://developer.crowdstrike.com/api-reference/collections/installation-tokens/) | The installer has a SHA-256 identifier. Deployment identity and token lifecycle are separate concerns. Token fields include labels, expiration, last use and revocation. | The portal verifies a pinned helper. The ZIP carries the portal address and optional public CA. A short-lived request binds approval to one device proof and hostname. Tokens remain available for software distribution. |
| [Hosts](https://developer.crowdstrike.com/api-reference/collections/hosts/) | A host has a stable identity, version and connection history. Host Timeline supports further investigation, including login sessions. | Show service check-in and traffic receipt side by side. Use endpoint IDs for links. Panoptic only knows about the inventory and events actually reported to it. |

### What a reviewer should see

1. **Enrollment** shows the hostname and request number. The operator matches both with Windows and enters the code. Approval alone proves authorization.
2. **Registered** means the console created the endpoint. **Configured** means the helper reported activation. An error at either stage needs its own recovery path.
3. **Last check-in** records a health report. The service state comes from Windows and the configured rule inventory comes from the files on disk. A one-time report can age out. Managed check-ins refresh that evidence.
4. **Latest receipt** records an accepted batch. A successful [controlled test](ENROLLMENT.md#verify-a-real-detection) establishes that one specific match made it through the pipeline. A quiet detection-only host can have a blank receipt.

## Investigation layout and options

The [CrowdScore and Incident Workbench overview](https://www.crowdstrike.com/en-us/blog/crowdscore-dramatically-reduces-alert-fatigue/) explains the distinction between alert volume and the work an analyst needs to review. Its [trend card](https://www.crowdstrike.com/content/dam/crowdstrike/www/en-us/wp/2019/12/Figure-4-1.png) puts the current value and change above a short trend with a direct route to incidents. A proprietary risk score cannot be inferred from counts of Fibratus matches.

The [published investigation walkthrough](https://www.crowdstrike.com/en-us/blog/how-crowdstrike-speeds-up-lateral-movement-investigations/) shows how the operator keeps context while narrowing a question.

| View in the example | Layout and interaction | Implication for Panoptic |
| --- | --- | --- |
| [Workbench navigation](https://www.crowdstrike.com/content/dam/crowdstrike/www/en-us/wp/2020/05/Picture3-1.png) | Summary, table, graph and events timeline share a tab row. Context-specific event search and incident editing sit below. | Keep the host, time range and selected evidence when switching from a detection to telemetry or a session. Preserve the return path to the filtered queue. |
| [Selected relationship](https://www.crowdstrike.com/content/dam/crowdstrike/www/en-us/wp/2020/05/Figure-2-3.png) | Time and a short description sit above a source-to-target line. Separate expandable sections hold host details, addresses, version and process context. | Start with the selected match and nearby process evidence. Show gaps explicitly. A reused PID or matching process name alone cannot establish ancestry or a cross-host edge. |
| [Alert reference](https://developer.crowdstrike.com/api-reference/collections/alerts/) | The API provides aggregation, filters, sorting, analyst assignment and status. It supports technique and tactic context. | Put the analyst's active filters, ownership and disposition near the queue and preserve them while drilling down. Keep original evidence available. |

## Next investigation improvements, in priority order

These are proposals for a later branch. This release leaves detection behavior unchanged.

1. **Collapse repeated matches for review.** The lab feed had four direct-disk matches for the same process within one second. Offer a grouped view using endpoint, rule identifier, process identity and a bounded time window. Display count, first and last time, severity range and individual rows. Keep different users, targets and dispositions separate. If identity is ambiguous, keep the rows separate. Test that four records can be opened and exported individually and that a different host stays separate.
2. **Explain severity and source.** Mark missing severity as unreported. Where a rule ID and revision match a known definition, show its configured severity separately from event metadata. Label the source as built-in or custom when known. Never infer benign activity from a familiar filename.
3. **Preserve context through investigation.** Open one host and an explicit time window from a match. Offer a local timeline, related records and evidence pins together. Returning to the queue should preserve the search, analyst, page and selection. Include a visible gap when raw collection is off or retention has removed events.
4. **Measure noise before changing policies.** Rank repeated matches by affected hosts, rate and newness. Link to the effective rule and its host or group scope. Keep rule changes explicit and auditable. Alert grouping must leave collection, severity and original evidence intact.

These changes fit an endpoint console. They need no additional ingestion service, arbitrary remote shell or upstream Fibratus fork. Detection-only data cannot supply a complete browsing or process history.
