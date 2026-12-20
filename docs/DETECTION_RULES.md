# Detection engineering

**Endpoint rules** lists the 134 built-in defaults alongside published custom rules. Select a group or host to review configuration and apply scoped changes. See [managed enrollment](ENROLLMENT.md).

Administrators and detection engineers can create revisions. Other console users can inspect and download saved YAML. Treat every rule, including upstream content, as a change to a security control. Review it before enabling it.

1. Open **Detection rules → New rule**. Edit the starter in place or use **Import YAML** for a single local Fibratus 3.1.1 file. Import replaces the editor contents. Files are parsed by Panoptic only on validation or save.
2. Give each independent rule a lowercase UUID and a unique name. Keep that UUID for edits and increase the native semantic version as appropriate. **Clone** copies a saved revision with a new identity.
3. Use **Preview** for highlighted YAML and **Validate** for structural checks. Save a draft for review. A draft does not change an existing publication.
4. Publish a reviewed revision, then select it in a [policy](POLICIES.md). Publication records approval in the server database. Install and validate locally for stock Fibratus. Publishing a policy revision can reach hosts following that policy via [managed deployments](DEPLOYMENTS.md).
5. To compare or restore versions, open a rule, select an earlier revision and review it beside the latest. **Restore as new version** publishes the displayed contents as another revision. Existing policy pins are unchanged. A concurrent save rejects stale editors with HTTP 409.

## A local pipeline check

Use the generated starter once on a test machine. This example is intentionally unmapped. Running Notepad alone provides no evidence of an ATT&CK technique.

```yaml
name: Notepad process created
id: b1d80949-0b0c-4297-aef1-5ee6f7df379a
version: 1.0.0
description: Benign test for the local alert pipeline
severity: low
enabled: true
tags: [test]
labels:
  severity: low
condition: evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
min-engine-version: 3.1.1
```

Once [onboarded](ENDPOINT_ONBOARDING.md) in detection mode, deploy this rule following [Policies](POLICIES.md). Start a fresh Notepad process and inspect the local alert, then the detection feed. The Fibratus HTTP output can include rule labels. Use a string label named `severity` matching the rule's severity if you want it in HTTP detections. A missing or unsupported label appears as unknown. The rule's top-level severity alone does not guarantee this field in the HTTP event.

## Validation boundaries

Panoptic uses a restricted subset of the [3.1.1 schema](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/rules.schema.json). It checks required fields, data types, supported engine version and basic syntax. Files must contain one rule, up to 32,768 characters. The editor normalizes YAML on save, including whitespace, quoting and comments. Quote strings that YAML might otherwise treat as booleans or dates.

The server excludes all `action` declarations, unknown fields, duplicate keys, YAML tags, aliases, anchors and Go templates. Rejecting an incompatible file leaves the original untouched. Fibratus [renders templates after schema validation](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/filters.go). Only install reviewed exports in administrator-controlled local directories.

Of the 134 top-level YAML rules checked in the v3.1.1 checkout, 84 passed the Panoptic structural import and serialization check. The remaining 50 declared response actions and were rejected. This exercise did not run Windows or compile conditions. Panoptic does not ship those upstream rules. Use the Windows **rules validate** command with your actual macros and configuration before deployment. A valid YAML file can still contain an invalid condition, unknown macro or incompatible field. Check the [native validation source](https://github.com/rabbitstack/fibratus/blob/v3.1.1/cmd/fibratus/app/rules/validate.go) for warnings, including missing ATT&CK references.

## ATT&CK mapping

Use the Fibratus string labels `tactic.id`, `tactic.name`, `technique.id`, `technique.name` and the corresponding `.ref` links where applicable. Add `subtechnique.id` for a specific sub-technique. Only assign a mapping defensible for that rule. The matrix prefers an exact sub-technique ID over the parent. It does not double count an alert under its parent. Unknown IDs remain visible in the source or feed but are excluded from matrix totals.

**MITRE ATT&CK** displays the Enterprise v16.1 matrix. Select a technique for the associated rules and a link to its detections. Select **All techniques** to see gaps. A technique may appear under several official tactics, irrespective of a rule author's choice of tactic label. The cards count unique technique IDs. A tactic fraction is the number of currently visible entries out of all entries in that tactic.

- Catalog mappings include latest drafts and currently published rules, across the entire catalog.
- Enabled rules are unique rule revisions selected by published policies, excluding `enabled: false`. Group filtering includes the group default and policy overrides on its members.
- Observations count retained incoming alert records grouped by reported technique. Filters use current host assignments, so moving an endpoint also changes the attribution of its past alerts. The detail link opens the feed across all groups for the technique.

These are indicators for investigation. They provide no proof of deployment, successful detection testing or complete coverage.

The bundled [derived index](../server/attack-16.1.json) uses the [official Enterprise ATT&CK STIX 16.1 bundle](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-16.1.json) with SHA-256 `8423d8dac3fc2feb825bb07d26e5f5d905e08a88f6fe4652cc20834cbe982813`. It retains ordered matrix tactic IDs and names, plus the 656 active technique and sub-technique IDs, names and associated phases. Revoked and deprecated entries are excluded. See the [MITRE license and disclaimers](../server/ATTACK-LICENSE.txt).

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
