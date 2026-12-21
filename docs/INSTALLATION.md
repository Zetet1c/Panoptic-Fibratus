# Install on Ubuntu Server 24.04 LTS

Start with a private VM, 2–4 vCPUs, 4–8 GB RAM and local SSD storage. Allow room for the OS, Docker layers, SQLite database, write-ahead log and a full backup. Start with detections only. Measure actual growth before sizing retention or enabling raw forwarding. One 2 KiB event per second adds about 169 MiB/day before indexes and normalized fields. Avoid network filesystems for SQLite.

## Install the Docker Engine and Compose plugin

Use [Docker's Ubuntu packages](https://docs.docker.com/engine/install/ubuntu/). These instructions assume a fresh VM and sudo access. On a managed host, ask its administrator to resolve conflicting packages first.

```sh
sudo apt-get update
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<SOURCES
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
SOURCES
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
```

Use Docker Engine 28+ for [loopback publication isolation](https://docs.docker.com/engine/network/port-publishing/). Keep the host and Engine patched. The `docker` group grants root-equivalent privileges. Continue using `sudo docker` if your account lacks Docker privileges. All Compose commands below run in the repository root.

## Start the console

For the guided LAN or VPN setup, clone the [release](https://github.com/arhodges20/Panoptic-Fibratus/releases/tag/v0.2.0-rc.3), enter its directory and run `sudo python3 scripts/setup.py`. Follow [portal certificate trust](PORTAL_ACCESS.md#3-trust-the-public-ca-certificate-once) and [Windows enrollment](ENROLLMENT.md). The steps below describe the manual loopback and external proxy options.

```sh
git clone --branch main https://github.com/arhodges20/Panoptic-Fibratus.git
cd Panoptic-Fibratus
sudo docker compose up -d --build --wait
sudo docker compose ps
curl -fsS http://127.0.0.1:8800/api/v1/health
sudo docker compose exec panoptic cat /data/setup-token
```

The build needs outbound HTTPS to GitHub, Docker Hub, npm and PyPI including package download hosts. No Node or Python installation is required on the VM. Startup creates the production Docker volume and migrates the SQLite schema. Copy the one-time setup token in a private terminal. Never paste it into logs or support tickets.

For direct browser access follow [Open Panoptic over your LAN or VPN](PORTAL_ACCESS.md). It covers a persistent HTTPS listener on the VM with a workstation allowlist and optional sensor subnet. Skip the tunnel instructions below when using this option.

For a temporary loopback connection, open a tunnel from the administrator workstation, replacing the SSH destination.

```sh
ssh -N -L 127.0.0.1:8800:127.0.0.1:8800 your-user@your-vm
```

Open <http://127.0.0.1:8800>. Use the setup token and a unique 12–128 character password to create the initial administrator. The token disappears after setup. Store the password in a password manager. Add a second trusted administrator for account recovery. Close the tunnel when finished.

| Listener | Intended access |
| --- | --- |
| TCP 22 on the VM | SSH from trusted administrators |
| TCP 8800 on loopback | Local console and reverse proxy |
| TCP 8801 on loopback | Optional [demo](QUICKSTART.md#try-synthetic-data) |
| TCP 443 on a private address | HTTPS from approved Windows hosts, operators and SIEMs |

Keep ports 8800 and 8801 bound to loopback. Block inbound Internet access. Use the network firewall to restrict TCP 443 to trusted subnets. Do this before starting a proxy. No inbound service on Windows is needed.

## Private HTTPS

The [Compose portal](PORTAL_ACCESS.md) automatically sets the origin and handles HTTPS. If you enabled it, skip the rest of this section. For an independently managed proxy use an existing trusted TLS proxy or the Caddy lab example below. Configure a DNS name, certificate with a matching subject alternative name, and full chain. Proxy to `http://127.0.0.1:8800` on the same host. Preserve the Host, Origin, Authorization and Content-Encoding headers. Avoid recording authorization headers, cookies, request bodies or query strings. Never publish demo.

Set the exact external origin, without a path, in `.env`. The following creates a new file only on a clean installation. For an existing deployment edit the single `PANOPTIC_ORIGIN` entry. Replace `panoptic.home.arpa` throughout with the DNS name pointing to your VM.

```sh
( set -C; printf '%s\n' 'PANOPTIC_ORIGIN=https://panoptic.home.arpa' > .env )
sudo docker compose up -d --wait panoptic
```

Use this HTTPS URL for subsequent logins. The origin enables secure browser cookies. To return to SSH-only access, first disable the proxy, then remove this setting and recreate the service.

### Example for a private lab

The sensor matcher includes the optional [managed rule](DEPLOYMENTS.md) path. Remove `/api/v1/sensor/sync` from the matcher when using stock sensors only.

This example assumes a dedicated VM on `192.168.50.10`, approved sensors on `192.168.50.0/24` and administrators and SIEMs on `192.168.60.0/24`. Change these addresses to match your network. Restrict unneeded inbound ports, including 80, before installing Caddy. The example replaces Caddy's packaged default site on a new host.

```sh
sudo apt-get install -y caddy
sudo tee /etc/caddy/Caddyfile >/dev/null <<'CADDY'
{
    auto_https disable_redirects
}
panoptic.home.arpa {
    bind 192.168.50.10
    tls internal
    @sensor {
        remote_ip 192.168.50.0/24
        method POST
        path /api/v1/ingest /api/v1/sensor/sync /api/v1/sensor/pair /api/v1/sensor/preflight /api/v1/sensor/enroll /api/v1/sensor/enrollment-status /api/v1/sensor/check-in
    }
    handle @sensor {
        reverse_proxy 127.0.0.1:8800
    }
    @management remote_ip 192.168.60.0/24
    handle @management {
        reverse_proxy 127.0.0.1:8800
    }
    handle {
        respond 403
    }
}
CADDY
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
sudo cat /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt > "$HOME/panoptic-lab-ca.crt"
sha256sum "$HOME/panoptic-lab-ca.crt"
```

Caddy generates a local authority. This host can issue certificates trusted by devices that accept that authority. Use only on dedicated lab devices you control. For a managed fleet use your organizational PKI. Transfer only the public root certificate to those devices via an authenticated channel and compare its SHA-256 hash through a trusted channel before import. Keep private keys on the CA host. Allow a moment for initial issuance.

On a Windows 11 lab machine, in elevated PowerShell from the directory containing the verified file, run the import **only after** checking the hash.

```powershell
Get-FileHash .\panoptic-lab-ca.crt -Algorithm SHA256
Import-Certificate -FilePath .\panoptic-lab-ca.crt -CertStoreLocation Cert:\LocalMachine\Root
Test-NetConnection panoptic.home.arpa -Port 443
```

On a management workstation with the CA file, check the HTTPS response.

```sh
curl --cacert panoptic-lab-ca.crt https://panoptic.home.arpa/api/v1/health
```

A sensor-only subnet deliberately receives HTTP 403 for the management UI and health route. Follow [Fibratus setup](FIBRATUS_SETUP.md) to verify authenticated ingestion.

## Storage settings

Copy selected overrides from [the environment example](../.env.example). Use integer days from 1 to 3650. `PANOPTIC_RETENTION_DAYS` defaults to 90 for detections, audit entries and failures. `PANOPTIC_RAW_DAYS` defaults to 7 for non-alert events. Deleting an event also removes its comments. Back up before reducing retention. Apply settings with `sudo docker compose up -d --wait`. Retention limits the age of retained data. Monitor free disk space and [verify backups](BACKUP_RESTORE.md).
