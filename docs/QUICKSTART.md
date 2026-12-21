# Start Panoptic

Use an Ubuntu VM with Docker Engine 28+ and Docker Compose v2. See [Installation](INSTALLATION.md) for a clean VM, private HTTPS and Windows certificate trust.

```sh
git clone --branch v0.2.0-rc.3 https://github.com/arhodges20/Panoptic-Fibratus.git
cd Panoptic-Fibratus
sudo python3 scripts/setup.py
```

On the **administrator PC**, verify and [trust the exported certificate](PORTAL_ACCESS.md#3-trust-the-public-ca-certificate-once) once. Open the HTTPS address printed by the wizard and enter the one-time setup token. Create an administrator with a unique password of 12–128 characters. Store the password securely.

1. Choose **Enroll sensor → Download Windows kit**. You can transfer that ZIP to a sensor-only network without giving the Windows endpoint console access.
2. On the x64 Windows lab VM choose **Extract All**, then open **Panoptic-Enroll.exe**. Approve elevation. Verify the address and compare any root fingerprint with the trusted console before accepting machine-wide trust.
3. Match the hostname and request number in **Sensor enrollment**. Enter the Windows code and approve. Keep setup open. Choose managed rules on Windows for recurring health reports and rule changes.
4. Look for a configured endpoint and a recent running service report. A first detection is a separate test. Follow [Verify a real detection](ENROLLMENT.md#verify-a-real-detection) to exercise the pipeline through **Telemetry**.

See [Windows setup and recovery](ENROLLMENT.md) for advanced options. Use [Installation](INSTALLATION.md) for loopback and external proxy setups.

## Try synthetic data

Start just the demo service on a trusted machine. Use an isolated browser profile because cookies can span ports on the same hostname. The demo grants automatic access to a synthetic administrator. Keep it on loopback.

```sh
docker compose --profile demo up -d --build --wait demo
```

Visit <http://127.0.0.1:8801>. For a remote VM use the same SSH command with both ports changed to 8801. Demo has a separate database and Docker volume. It cannot ingest live telemetry. To stop only this service, run `docker compose --profile demo stop demo`.
