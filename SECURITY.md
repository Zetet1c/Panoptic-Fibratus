# Security reporting and deployment

This is a development build. Use an isolated lab first. Read the [trust boundaries](docs/SECURITY_ARCHITECTURE.md) and [limitations](docs/LIMITATIONS.md) before connecting a Windows machine.

Please report sensitive findings privately through the repository's **Security → Report a vulnerability** option if enabled. Otherwise open a blank request for a private contact channel without disclosing technical details. Include the affected commit, environment, impact and a minimal synthetic reproduction in the private report. Never send passwords, cookies, API keys, setup files, backups, customer telemetry or private certificates.

If you suspect exposure, isolate the affected route, preserve logs securely, invalidate exposed credentials, check administrative audit records and review SIEM access. Rotate affected enrollment passwords on both the console and Windows. Verify restored data and credential state before resuming collection.
