# Changelog

## v0.2.0-rc.3

- Replaced the endpoint detail dialog with seven host views and direct navigation between devices in the current list.
- Added a read-only endpoint history, separate assignment and enrollment policy details, and sorting by service check-in.
- Added collapsible sidebar sections, keyboard host search, and saved column preferences. Existing permissions still apply.
- Console-only update from rc.2. Keeps the pinned Windows helper, existing enrollment workflow and database schema.

## v0.2.0-rc.2

- Added reusable Windows kits, guided certificate verification, admin approval by device code and live enrollment progress.
- Separated service reports from traffic in the dashboard and inventory. Preserved advanced token deployment and adoption.
- Schema 5 adds expiring pairing requests. Snapshots clear them. Rerun the private portal wizard or update external sensor routes.

## v0.2.0-rc.1

- Added the private Compose setup wizard, expiring enrollment grants, checksum-verified Windows install commands and existing-host adoption.
- Added endpoint and group decisions, built-in rule inventory, custom IOA deployment, optional scheduled check-ins and local Telemetry.
- Schema 4 adds enrollment, rule settings and sensor reports. Snapshots invalidate unredeemed tokens. Back up before upgrading. Refresh proxy routes.

## v0.1.0

- Added optional direct HTTPS access over a private network through a Compose proxy, with separate operator and sensor permissions.
- Added time-limited investigation sessions for one endpoint, evidence pins, notes, action history and JSON export. Schema 3 adds three tables and a receipt index. Back up before upgrading.

- Added a single-container deployment, SQLite migrations, private first-run setup, four interactive roles and scoped SIEM keys.
- Added Fibratus 3.1.1 HTTP batch ingestion, inventory, health classification, triage, event search and process timelines.
- Added alert-only YAML revisions, pinned policies, manual export and an Enterprise ATT&CK 16.1 matrix.
- Added an isolated synthetic demo, a browser console, REST documentation, Elastic and Splunk collectors, operator guides and automated verification.

- Added opt-in HTTPS delivery of additive process detections in a custom Fibratus 3.1.1 lab build. Added schema version 2, per-host history, pins, rollback, clear requests and management heartbeats. Stock installations continue to use manual deployment.
- Added a live view of accepted telemetry and an audited, operator-led review handoff to Kibana or Microsoft Defender.

This entry records development work. No binary, image or release was published.
