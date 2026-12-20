# Contributing to Panoptic

Start with the [development environment](README.md#local-development). Read the [architecture](docs/ARCHITECTURE.md) and pinned [Fibratus review](docs/FIBRATUS_ARCHITECTURE.md) before changing the event contract. Use a local branch and submit a focused pull request with the problem, expected behavior, tests and any migration or security impact. Include screenshots for visible changes. Contributions use the repository's Apache 2.0 license.

## Live editing

Activate the Python virtual environment, then run the following in separate terminals from the root.

```sh
PANOPTIC_DATA=./data/dev PANOPTIC_DEMO=1 python -m uvicorn server.main:app --reload --port 8000 --no-access-log
```

```sh
cd web
npm run dev -- --host 127.0.0.1
```

Vite proxies the API and guides to port 8000. Build the frontend before using the offline API viewer. To test real setup omit demo mode and use a separate empty directory. Keep all development listeners on loopback.

## Verification

```sh
python -m pytest -q
ruff check server tests examples scripts
ruff format --check server tests examples scripts
(cd web && npm run build && npx --no-install prettier --check src index.html vite.config.ts)
python -m pip install playwright==1.62.0
python -m playwright install chromium
python scripts/browser.py
python scripts/sync_contract.py
docker compose --profile demo config --quiet
python scripts/smoke.py
```

The sync contract test requires Go 1.26.x and OpenSSL on Linux. It creates a temporary certificate, starts a loopback HTTPS server and checks the Go client's offer and acknowledgment using a test callback. Windows CI separately tests native compilation and synthetic events. See the [optional build guide](native/README.md).

The browser script uses a temporary local server and database on Linux. Set `CHROMIUM` to a compatible executable if needed. The Compose check builds a disposable project, uses loopback ports 18800 and 18801, creates a backup, restores to temporary storage, recreates the server and removes only that test project's resources. For schema validation use the [pinned upstream checkout](docs/FIBRATUS_ARCHITECTURE.md#reproduce-the-configuration-check). Never substitute real logs for synthetic test evidence.

## Design expectations

Keep the native engine responsible for capture and evaluation. Preserve local detection as the safe default. Document the basis of each reported health state and any upstream assumptions. Keep SQL parameters bound, mutations authorized on the server, generated credentials out of logs, and tests isolated from production. Update guides, migration tests, PLAN.md and PROGRESS.md with substantial changes.
