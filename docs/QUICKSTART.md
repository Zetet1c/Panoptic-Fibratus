# Start Panoptic

Use an Ubuntu VM with Docker Engine 28+ and Docker Compose v2. See [Installation](INSTALLATION.md) for a clean VM, private HTTPS and Windows certificate trust.

```sh
git clone --branch main https://github.com/arhodges20/Panoptic-Fibratus.git
cd Panoptic-Fibratus
docker compose up -d --build --wait
docker compose exec panoptic cat /data/setup-token
```

For a remote VM, [enable direct HTTPS access](PORTAL_ACCESS.md) and bookmark your LAN or VPN address. The default loopback setup works locally at <http://127.0.0.1:8800>. For a temporary tunnel, run this on your workstation and keep the SSH session open.

```sh
ssh -N -L 127.0.0.1:8800:127.0.0.1:8800 your-user@your-vm
```

Paste the one-time token into the setup form. Create an administrator with a unique password of 12–128 characters. Store the password securely. The first dashboard is empty.

1. Set up [private HTTPS](INSTALLATION.md#private-https) on the VM before connecting Windows.
2. Use [endpoint onboarding](ENDPOINT_ONBOARDING.md). Start in detection mode. Raw forwarding disables the local Fibratus rule engine.
3. Check the endpoint's last receipt and inspect the [sensor health criteria](SENSOR_HEALTH.md). A quiet endpoint can remain unverified.
4. Explore [live activity](LIVE_INVESTIGATION.md). Use the [deployments guide](DEPLOYMENTS.md) for optional process-rule delivery in a Windows lab.
5. Create a scoped API key for a [read-only SIEM integration](ELASTIC_INTEGRATION.md).

## Try synthetic data

Start just the demo service on a trusted machine. Use an isolated browser profile because cookies can span ports on the same hostname. The demo grants automatic access to a synthetic administrator. Keep it on loopback.

```sh
docker compose --profile demo up -d --build --wait demo
```

Visit <http://127.0.0.1:8801>. For a remote VM use the same SSH command with both ports changed to 8801. Demo has a separate database and Docker volume. It cannot ingest live telemetry. To stop only this service, run `docker compose --profile demo stop demo`.
