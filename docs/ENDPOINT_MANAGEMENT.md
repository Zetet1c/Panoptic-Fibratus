# Work with one Windows endpoint

Open **All endpoints** and select a hostname. For a faster route, press **Ctrl+K** or **Cmd+K**, enter at least two characters of a hostname or IP address and select a match. Use the arrow keys and Enter or select a result with the mouse. Search also finds pages inside collapsed sidebar sections.

## Keep your place

- Use **Columns** to choose the fields you need. Your browser remembers separate choices for **All endpoints** and **Sensor health**. **Restore defaults** resets the current view.
- Sort by **Last check-in** to compare service reports. **Latest receipt** shows accepted event batches. The two times often differ on a quiet machine.
- Use the previous and next endpoint arrows to compare the same view on adjacent devices in the current result page. The selected tab and record filters follow you. Record details stay with their host.
- Use the back link above the hostname to return to the inventory search, sort order and page. Opening a host from **Sensor health** starts on its health view and returns to that list.
- Select a sidebar heading to collapse or expand its section. The active destination stays visible. The browser saves these choices. Search text and record filters can appear in browser history, so review links before sharing them.

## Choose a view

| View | What you can do |
| --- | --- |
| Overview | Review identity, service reports, traffic, detection count and desired policy. Select a summary or recent activity to go deeper. Copy the hostname with the button next to it. |
| Detections | Search matches for this endpoint, inspect source evidence and triage records with the appropriate role. |
| Activity | Review retained detections and raw events together. Clearing filters keeps this device selected. Raw events are available only if collected. |
| Detection rules | Compare desired and last reported rule settings. Administrators can manage host overrides with the existing confirmation step. Unknown means inventory is missing. A reported setting cannot prove runtime execution. |
| Policies | Compare the endpoint or inherited group assignment with the revision captured at enrollment. The optional native deployment has separate status. |
| Sensor health | Check setup, service state, last check-in and receipt times. Administrators can rotate credentials here. [Review recovery steps](ENDPOINT_ONBOARDING.md) before rotation. |
| History | Review the latest 50 retained milestones and changes in server time. Only administrators see audit-derived entries. |

**History coverage.** The console retains the latest report and specific receipt milestones. It does not keep every heartbeat. The view includes retained ingestion failures and deployment history. It omits historical group-wide changes because past membership cannot be established. A rule edit indicates a decision. Check the reported inventory to confirm delivery.

**Next steps.** Open **Live activity** to watch new receipts or **Investigate** to review process relationships. Analysts and administrators can [start an investigation session](INVESTIGATIONS.md). A session started from an individual record also pins the evidence.
