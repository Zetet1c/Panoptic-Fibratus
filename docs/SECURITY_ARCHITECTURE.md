# Security architecture

Panoptic handles sensitive Windows activity. Run it on a private administration network with a dedicated hostname, trusted TLS and protected storage. A person with Docker, host root or backup access can read the database and control the application. Keep that access separate from routine analyst accounts.

## Trust boundaries

| Boundary | Controls | Residual risk |
| --- | --- | --- |
| Administrator to console | First-run file with a random 256-bit token, Argon2id passwords, eight-hour opaque sessions, HttpOnly and SameSite Strict cookies, JSON and browser origin checks, security headers | Local authentication has no MFA or SSO. Protect the administrator workstation and tunnel. |
| Windows to ingestion | Separate random per-host password over HTTPS Basic, exact case-insensitive host match, body limits, validation, transaction and deduplication | A compromised endpoint can forge its own activity or withhold events. Basic authentication does not attest sensor identity. |
| Managed sensor to sync | Local marker, administrative delivery choice, HTTPS Basic per host, host binding, bounded process expressions, native compilation and last known good cache | The enrollment password grants access to that host’s offered rules and can forge its reports. Protect local files and the TLS proxy. SHA-256 identifies content. There is no independent publisher signature or attestation. |
| SIEM to read API | Independent high-entropy Bearer keys with explicit dataset scopes, backend read-only checks, last-use time, rate limits and revocation | A collector can read every record in a selected feed, including raw details. No tenant isolation. |
| Application to disk | Non-root UID 10001, read-only container filesystem, local Docker volume, foreign keys, bound SQL values and fixed column lists | SQLite and snapshots contain plaintext evidence. Use encrypted host storage and encrypted backup media. |
| Server to Windows | Operator-reviewed YAML fragments and versioned ZIPs. Managed rules exclude response actions, templates and YAML tags. No server connection to the sensor. | Local operators must check the entire merged file, existing rules and macros. Native evaluation is privileged. Review each publication. |

## Access model

Every console account has access to retained evidence, endpoint notes, the user directory, rule sources, published downloads and guides. Only grant accounts to trusted personnel. Roles apply globally.

| Role | Additional permissions |
| --- | --- |
| Read Only | Baseline console access and local evidence exports |
| SOC Analyst | Triage, assignment, tags, comments, audited handoff preparation and own investigation sessions |
| Detection Engineer | Create, validate, revise and publish rules and policies, including changes that reach hosts following a policy |
| Administrator | All of the above, review and closure of other analysts’ sessions, enrollment, groups, delivery preferences, credential management, user administration, system statistics and audit |
| SIEM Integration | No interactive account. Select individual GET scopes when issuing a key. |

The server checks roles independently of the interface. User changes invalidate that user's sessions. Self-demotion is blocked. A password change replaces all existing sessions with a fresh session. Keep a second administrator available for recovery. Operators can revoke a key, replace a per-host credential and disable a user. Credentials do not automatically expire except for browser sessions. Schedule rotations.

## Operating controls

- Keep production and the auto-login demo separate. Use different browser profiles. Never proxy the demo to a network.
- The setup file is readable inside the protected volume until the first account is committed. Retrieve it through Docker in a private terminal. No default passwords. Restrict active Windows configuration, candidates and backups because the generated fragment must contain a recoverable password. API, sensor and session tokens are stored as SHA-256 digests on the server.
- The [Compose portal](PORTAL_ACCESS.md) derives `PANOPTIC_ORIGIN` and uses a private CA. Protect the signing key in the portal volume. For external proxies set `PANOPTIC_ORIGIN` before accepting remote clients. This enables Secure cookies and HSTS. Terminate TLS on the same host and allow only the ingestion route and the optional sync route from sensors. Do not rely on forwarded client addresses. Avoid HTTP request or query logs containing secrets, indicators or sensitive search terms.
- The application denies cross-origin browser writes. Set limits at the reverse proxy as well. Login, password change and setup share 30 attempts per minute per process. There are four concurrent ingestion processing slots. See [API limits](API.md). Busy or unreachable collectors can lose telemetry.
- Treat endpoint text as untrusted. The console renders text through React, downloads evidence as data and quotes CSV cells with formula protection. Inspect exports with appropriate safe viewers. Browser-local saved searches and history can contain sensitive data. Avoid shared workstations.
- Audit records cover account operations, logins, key changes, enrollment, policy edits, deployment changes, handoff preparation, exports of published policies and investigation changes. Audit records reside in the same database and expire. They are neither tamper-proof nor a comprehensive read-access log. Poll audit with an independent collector for externally retained history.
- Backups include analyst workspaces and exclude browser login sessions but retain account and key hashes. A restore can reinstate revoked credentials. Follow [recovery and rotation](BACKUP_RESTORE.md). Retention deletes records logically. It does not guarantee physical erasure.
