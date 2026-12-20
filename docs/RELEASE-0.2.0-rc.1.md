## Panoptic enrollment and endpoint rules

This prerelease is for isolated Windows testing with Fibratus 3.1.1. Back up the database before upgrading to schema 4. Build the console from this tag and refresh the private HTTPS proxy routes. No Docker images are published.

- Enroll with a temporary token, or adopt an existing compatible detection host.
- Review 134 built-in rules and apply scoped decisions for 84 alert-only defaults and supported published custom detections.
- Opt into a visible five-minute Windows task for health and managed rules. Rule changes briefly restart Fibratus.
- Browse received detections and raw events together in local Telemetry. Stock detection mode forwards matches only.

The Windows x64 helper is unsigned. Compare its SHA-256 with SHA256SUMS before use. The separate upstream MSI is pinned and signature-checked. Automated tests use the extracted CLI and synthetic traffic. Verify real service behavior, capture and recovery in a VM before rollout.

[Setup and recovery guide](https://github.com/arhodges20/Panoptic-Fibratus/blob/v0.2.0-rc.1/docs/ENROLLMENT.md)
