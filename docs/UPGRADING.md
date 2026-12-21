# Upgrade or uninstall

## Upgrade

Schedule a maintenance window. Endpoint forwarding may lose batches during downtime. Check the changelog and [back up first](BACKUP_RESTORE.md). Keep a copy of the deployment settings and prior Git commit.

For v0.2.0-rc.2 to v0.2.0-rc.3, use your existing checkout and volumes. A normal console rebuild is sufficient. The schema, proxy routes, Windows installer and check-in task are unchanged. Existing devices stay enrolled. If you installed from the rc.2 tag, run these commands in the original checkout after confirming that `git status --short` is empty.

```sh
git fetch origin tag v0.2.0-rc.3
git switch --detach v0.2.0-rc.3
sudo docker compose up -d --build --wait panoptic
sudo docker compose ps
```

Schema 5 adds interactive pairing. Use the wizard to recreate the proxy and export the public Caddy CA to the application. External proxies must permit sensor POST requests to `/api/v1/sensor/pair`. Restart pending setup after a restore. Existing helpers and enrolled endpoints can continue to check in.

Schema 4 adds token enrollment, desired rule settings and configuration reports. Pause managed tasks while restoring a backup. Use the pre-upgrade snapshot to revert. Existing hosts keep their identity and do not become managed automatically.

To test this candidate from a clean v0.1.0 or v0.2.0-rc.1 checkout after backup, use the following commands. Keep the existing Compose project and volumes. The portal wizard handles private LAN and VPN installations. If you use an external proxy, use the manual build below and update the [sensor routes](ENROLLMENT.md).

```sh
git fetch origin tag v0.2.0-rc.3
git switch --detach v0.2.0-rc.3
sudo python3 scripts/setup.py
```

Schema 3 adds investigation history and an endpoint receipt index. Allow time and free disk space for the index on first startup. Use a pre-upgrade backup if you need to return to an earlier schema. The [optional HTTPS portal](PORTAL_ACCESS.md) uses a separate persistent volume for certificate authority data.

Version 2 of the database schema adds deployment tracking. Existing hosts start with manual delivery. An older server requires a pre-upgrade snapshot. Before reverting a managed installation, [clear managed rules](DEPLOYMENTS.md#recover-or-turn-off-delivery) and verify reports. A restored database can change targets on the next poll.

Run the following from the original checkout on your chosen branch. Prepend `sudo` to Docker commands where needed. Start with a clean working tree and stop if Git reports a conflict or local changes.

```sh
git status --short
git rev-parse HEAD
git pull --ff-only
docker compose config --quiet
docker compose build --pull panoptic
docker compose up -d --wait
docker compose ps
curl -fsS http://127.0.0.1:8800/api/v1/health
```

Adjust the port for a custom deployment. Verify login, historical data and receipt of new events. Containers run automatic migrations at startup. Preserve the project name, `.env` and volume mapping. A renamed checkout can select a new volume and display setup unexpectedly. Stop at that point and check your project name.

For rollback, stop the upgraded service, return to the prior code in a clean checkout and [restore the matching snapshot](BACKUP_RESTORE.md#restore-into-a-new-volume) under a new project name. A downgrade can encounter an incompatible schema. Keep the upgraded volume for comparison.

## Uninstall

Remove the Panoptic Sensor Check-in scheduled task from any opted-in hosts. Retire SIEM polling and restore backed-up local Fibratus outputs on affected Windows systems. Keep local detection enabled. Revoke credentials, take a final backup, remove the private proxy route and retire DNS and firewall entries. Remove lab CA trust from clients only after checking dependencies.

```sh
docker compose --profile demo down
```

This removes containers and the Compose network. Named volumes persist. To **permanently delete production and demo data and the optional portal CA**, first verify backups and the project name in `docker compose config`, then intentionally use `docker compose --profile demo down --volumes --rmi local`. Keep shared Docker infrastructure intact. Remove the local checkout when no local settings or other work remain there.
