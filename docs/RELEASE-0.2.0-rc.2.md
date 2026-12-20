# Guided Windows enrollment

This candidate targets isolated x64 Windows testing with stock Fibratus 3.1.1. Use the [matching console and setup wizard](https://github.com/arhodges20/Panoptic-Fibratus/blob/v0.2.0-rc.2/docs/QUICKSTART.md).

- Download a reusable ZIP from **Sensor enrollment**. It includes the portal settings and the verified Windows helper. There is no enrollment credential in the ZIP.
- Extract both files, run **Panoptic-Enroll.exe**, verify the address and any private CA fingerprint, then approve the matching Windows code in the console.
- Watch registration, configuration, service check-in and first receipt separately. Opt into the visible five-minute task on Windows for managed rules.
- Existing tokens and adoption remain under **Advanced · Tokens & adoption**. Existing endpoints need no re-enrollment.

The standalone release EXE is unsigned. Use the console kit for guided setup. For advanced deployment verify the release checksum and supply the origin explicitly. Fibratus uses the pinned official MSI. Review its stock response rules before testing. The administrator's browser must trust the portal before sign-in. Adding a Caddy root grants machine-wide trust on Windows and requires local consent.

Schema 5 adds pairing requests. For upgrades, preserve the project and volumes, take a pre-upgrade snapshot and rerun the wizard to refresh the public certificate and proxy routes. External proxies need the additional sensor POST route at /api/v1/sensor/pair.

[Setup and recovery](https://github.com/arhodges20/Panoptic-Fibratus/blob/v0.2.0-rc.2/docs/ENROLLMENT.md) · [Research and investigation priorities](https://github.com/arhodges20/Panoptic-Fibratus/blob/v0.2.0-rc.2/docs/FALCON_RESEARCH.md)
