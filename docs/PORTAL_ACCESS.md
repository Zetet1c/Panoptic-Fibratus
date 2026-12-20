# Open Panoptic over your LAN or VPN

Use the optional Compose portal to go directly to **https://192.168.50.10** from an approved workstation. Substitute your VM’s private address throughout. After setup you can bookmark the URL and sign in without an SSH tunnel. A dedicated DNS name is optional.

The portal adds Caddy on **TCP 443** and keeps the application and demo ports on loopback. It uses a persistent private certificate authority (CA). This approach suits a private lab where you control the client trust stores. For managed fleets, use an [existing proxy with organizational certificates](INSTALLATION.md#private-https) instead. Choose one proxy per IP and port.

## 1. Pick the VM and workstation addresses

Use a Docker Engine 28+ Linux VM with Compose v2. See [installation prerequisites](INSTALLATION.md). Assign a stable address to the VM, and reserve the workstation address if using DHCP. Check the server with `ip -br -4 address` and the Windows workstation with `ipconfig`. Use the workstation’s source address **as seen by the VM**, including any VPN routing.

Restrict inbound TCP 443 to the intended sources at the network firewall. Docker port publishing may bypass ordinary host firewall rules. Keep the portal off the public Internet. Place it directly on the trusted network. A shared NAT or another proxy can make multiple people appear to come from the same address.

## 2. Enable the portal

For a new deployment, clone the repository version containing this guide. For an existing deployment, [back up](BACKUP_RESTORE.md) and use the **same checkout, project name and volumes**. Changing the origin recreates the application and can interrupt incoming telemetry briefly.

**Guided setup** runs from the checkout after installing Docker Engine 28+ and Compose. Run `sudo python3 scripts/setup.py`. Confirm the VM address, administrator IP and optional sensor subnet. When available, the SSH session supplies address defaults. Existing portal settings are reused. An external proxy configuration is left alone. The wizard recreates both containers, prints the private address and exports a public certificate named `panoptic-<hash>.crt`. Skip the manual configuration and export steps below. Use this file name for the trust steps.

**Manual alternative**. From the repository root edit `.env`, preserving any other overrides. Add these three lines once, replacing both example IPs. Leave `PANOPTIC_ORIGIN` unset. Compose derives it from the portal address.

```dotenv
COMPOSE_FILE=compose.yaml:compose.https.yaml
PANOPTIC_BIND_IP=192.168.50.10
PANOPTIC_ADMIN_NET=192.168.60.25
```

- `PANOPTIC_BIND_IP` is a single IPv4 address assigned to the VM. It determines which interface listens.
- `PANOPTIC_ADMIN_NET` is one trusted workstation IP or a network such as `192.168.60.0/24`. Start with one workstation. This grants network access to the console and API. Panoptic still checks login and permissions.
- Set `PANOPTIC_HOST=panoptic.home.arpa` if you prefer a DNS name. Create a private DNS record pointing to the VM and use that name for every browser, sensor and collector. Supply a lowercase fully qualified name without a scheme, port, path or trailing dot.
- Optionally set `PANOPTIC_SENSOR_NET=192.168.50.0/24` for Windows sources. From this network Caddy allows only POST to `/api/v1/ingest`, `/api/v1/sensor/sync`, `/api/v1/sensor/pair`, `/api/v1/sensor/preflight`, `/api/v1/sensor/enroll`, `/api/v1/sensor/enrollment-status` and `/api/v1/sensor/check-in`. A host matching the admin range gets full network access, so choose the ranges carefully. Omit this line for admin access only.

Private IPv4 ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and VPN addresses within `100.64.0.0/10` are supported. The proxy checks values on startup. Public and wildcard binds are unsupported.

```sh
chmod a+r deploy/Caddyfile
docker compose config --services
docker compose up -d --build --wait
docker compose ps
```

Verify both `panoptic` and `portal` are listed and healthy. Check the published address in `docker compose ps`. If `portal` is missing, verify the `COMPOSE_FILE` line and remove conflicting shell overrides or explicit `-f` flags.

## 3. Trust the public CA certificate once

On the VM export **only the public root certificate**. The private key remains in the `portal-data` Docker volume. Protect access to Docker and this volume. Anyone holding the CA key can issue certificates trusted by your workstations.

```sh
docker compose exec -T portal cat /data/caddy/pki/authorities/local/root.crt > "$HOME/panoptic-root.crt"
sha256sum "$HOME/panoptic-root.crt"
docker compose exec -T panoptic python -m server.portal < "$HOME/panoptic-root.crt"
```

The last command copies only the public CA to the application for Windows kits. The setup wizard handles this automatically. Repeat after a CA change and discard old kits. The CA key stays in the portal volume.

Transfer the file to the administrator workstation over an authenticated channel. Compare the complete SHA-256 fingerprint with the result on the VM using a trusted channel before importing. For a Windows browser, open PowerShell in the folder containing the certificate.

```powershell
Get-FileHash .\panoptic-root.crt -Algorithm SHA256
```

Once verified, install it for your user and restart your browser. Record the certificate thumbprint for later removal.

```powershell
Import-Certificate -FilePath .\panoptic-root.crt -CertStoreLocation Cert:\CurrentUser\Root
```

For a Linux workstation verify the HTTPS connection with `curl --cacert panoptic-root.crt https://192.168.50.10/api/v1/health` and import the verified root into the browser's trusted authorities. Browsers with separate trust stores may need their own import. The Windows kit offers to add this same verified CA to the Local Computer store after pairing. For advanced token deployment, [install machine trust separately](INSTALLATION.md#example-for-a-private-lab).

## 4. Sign in

Open **https://192.168.50.10** or the configured DNS URL. Use standard HTTPS port 443. On first setup only, obtain the token privately on the VM and create your administrator account.

```sh
docker compose exec panoptic cat /data/setup-token
```

Existing installations use their current accounts. If setup unexpectedly reappears, stop and verify the project and volumes. Use this same HTTPS origin for [endpoint enrollment](ENROLLMENT.md). Check that a sensor-only workstation gets HTTP 403 for the console.

## Maintenance and recovery

- **HTTP 403** usually means the source address differs from `PANOPTIC_ADMIN_NET`. Check VPN and DHCP changes. A denied sensor trying to load the console is expected.
- **Certificate warning** means the certificate name or trust needs attention. Verify the browser URL, system clocks, root fingerprint and trust store. Never click through a warning.
- **Unhealthy portal** can indicate an invalid network setting, unreadable Caddyfile, absent interface or conflicting listener. Check `docker compose logs --tail=40 portal` and `docker compose ps`.
- **Updates** use `docker compose up -d --build --wait` from the same directory. After changing the Caddyfile, recreate the portal with `docker compose up -d --force-recreate --wait portal`. Keep the `portal-data` volume. A new CA requires replacing client trust. Application database snapshots exclude the CA.
- **Rollback to local access** starts with `docker compose stop portal` and `docker compose rm -f portal` while the override is still active. Remove the portal lines from `.env`, leave `PANOPTIC_ORIGIN` unset and run `docker compose up -d --wait panoptic`. Close the firewall rule. Remove the verified CA from client trust stores after confirming no remaining service needs it.
