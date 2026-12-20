# Troubleshooting

Run these in the original checkout with Docker access. Read logs locally and redact hostnames, addresses, telemetry and credentials before sharing anything.

```sh
docker compose version
docker compose config --quiet
docker compose ps -a
docker compose logs --tail=80 panoptic
curl -fsS http://127.0.0.1:8800/api/v1/health
docker compose exec -T panoptic df -h /data
```

| Symptom | What to check |
| --- | --- |
| Build fails before startup | Check free disk, outbound DNS and HTTPS for Docker Hub, PyPI and npm. On a TLS-inspecting network, supply the approved CA to the daemon and build steps. Keep certificate checks enabled. |
| Port already in use | Set `PANOPTIC_PORT` or `PANOPTIC_DEMO_PORT` in `.env`. Recreate the service and update the proxy or tunnel. |
| VM responds only locally | Loopback is the default. Use the [SSH tunnel](QUICKSTART.md) or [private HTTPS](INSTALLATION.md#private-https) instead of publishing the container on all interfaces. |
| Unhealthy container or restart loop | Inspect logs, free disk and settings. Retention must be 1–3650 days. Use the provided local volume so UID 10001 can write. A database newer than the app requires the corresponding code revision. |
| Setup appears on an existing server | Check project name and volume with `docker compose config` and `docker volume ls`. Stop and reconnect the correct volume before creating accounts. |
| No setup token | The file exists only before first setup in production. Use an existing administrator to recover another user's account. A lost last administrator requires a known-good [backup](BACKUP_RESTORE.md). |
| Browser fails to sign in or receives 403 | Use the exact HTTPS origin from `.env` and verify the proxy preserves Host and Origin. Secure cookies require HTTPS. Check source subnet access. After changing settings run `docker compose up -d --wait`. |
| Sensor sees TLS errors | Verify time, DNS, certificate chain, hostname and Local Machine trust. Check TCP 443 from Windows. The lab sensor subnet permits POST to ingest and, if enabled, sensor sync. |
| No detections | Check the [native configuration](FIBRATUS_SETUP.md), exact hostname, enabled rules, current sensor credential, proxy and Fibratus logs. Detection mode may be quiet. Review [sensor health](SENSOR_HEALTH.md) separately. |
| Polling receives 401, 403 or 429 | Check the read key and scope. A sensor credential cannot poll. Honor Retry-After, keep the last successful cursor and retry slowly. |
| Disk usage stays high after expiry | SQLite can reuse freed pages without shrinking the file. Check event rate, retention and available storage. Avoid copying an active SQLite file or removing its write-ahead log. |
| Demo looks empty after long inactivity | Demo uses persistent synthetic data. Start a fresh isolated demo using `docker compose -p panoptic-lab2 --profile demo up -d --build demo` after stopping the first demo to release the port. |
