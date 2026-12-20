# Back up and restore

## Online snapshot

Run from the installed checkout with Docker access after administrator setup. Use `sudo docker` if required. The bundled tool uses SQLite's online backup API and runs integrity and foreign key checks. It removes browser sessions and revokes all enrollment grants in the copy. After restore, issue fresh tokens for new devices and review scoped choices before allowing managed sync. Investigation notes, session history and pin references are included. The optional HTTPS proxy’s private CA is stored separately in the portal volume. Preserve that volume or distribute a newly verified public root after recovery. The live database and active sessions remain untouched. Leave room in both the Docker data volume and backup destination for a full extra database.

```sh
(
  set -eu
  umask 077
  mkdir -p "$HOME/panoptic-backups"
  name="$HOME/panoptic-backups/$(date -u +%Y%m%dT%H%M%SZ)"
  docker compose exec -T panoptic python snapshot.py backup > "$name.db.partial"
  mv "$name.db.partial" "$name.db"
  git rev-parse HEAD > "$name.commit"
  sha256sum "$name.db" > "$name.sha256"
  printf 'Saved %s.db\n' "$name"
)
```

The `-T` option keeps the stream binary. An interrupted run can leave a partial file. Only use a completed backup with verified provenance. A checksum detects accidental corruption. Keep an authenticated, encrypted copy off the VM. Protect it like production data since it includes stored telemetry, analyst notes, accounts, credential hashes and the historical state of revocations. Schedule snapshots to suit your acceptable data loss window and expire them under your data retention policy. Never commit backups.

Back up `.env`, TLS settings and protected certificate material separately. Preserve the Compose project name and Git revision in recovery records. The demo database is excluded.

## Restore into a new volume

Practice on a separate private VM without active sensors or proxy traffic. Use the saved Git revision, the desired `.env` retention values and a **fresh Compose project name**. The restore command requires an empty volume. The example picks a different loopback port and leaves the external origin blank for local verification.

```sh
name="$HOME/panoptic-backups/REPLACE_WITH_BACKUP_TIMESTAMP"
sha256sum -c "$name.sha256" &&
  git switch --detach "$(cat "$name.commit")"
```

Stop if either step fails. For backups moved between hosts, compare the recorded hash to `sha256sum "$name.db"` using the new path. Then run the following commands from the restored checkout.

```sh
export COMPOSE_PROJECT_NAME=panoptic-recovery
export COMPOSE_FILE=compose.yaml
export PANOPTIC_PORT=18880
export PANOPTIC_ORIGIN=
docker compose build panoptic &&
  docker compose run --rm --no-deps -T panoptic python snapshot.py restore < "$name.db" &&
  docker compose up -d --wait panoptic &&
  curl -fsS http://127.0.0.1:18880/api/v1/health
```

Startup immediately applies retention. Verify login with the account state at backup time, audit history, inventory, rules and sample record counts. Reconcile user access, API keys, endpoint credentials and SIEM cursors before reconnecting clients. An older backup can restore previously revoked access and rewind IDs. Rotate any credential changed or revoked since the backup. Review the missing time range with downstream consumers.

For a production cutover, stop the old project from its original shell after a final backup. Persist the recovery project name in the restored checkout's `.env`. Unset temporary shell overrides, including `COMPOSE_FILE`. For the [Compose portal](PORTAL_ACCESS.md) verify the CA and volume for the new project before enabling it. For an external proxy set the origin and backend port. Run `docker compose up -d --wait`. Confirm the name and mounted volume with `docker compose config`. Keep the original volume offline until recovery is verified. For a drill, run `docker compose down` in the recovery shell and close that shell.
