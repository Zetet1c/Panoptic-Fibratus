# Optional Windows build for managed process rules

The stock Fibratus 3.1.1 MSI can forward events to Panoptic. **Only this custom build can pull managed rules.** It adds a listener to the existing Fibratus process, behind an explicit local opt-in. It uses the same event source, native filter compiler, configured alert senders and HTTP output. It installs no service and starts no remote shell.

## Build in a clean Windows lab

Use 64-bit Windows, Git, PowerShell 7 and Go 1.26.x. Start in the Panoptic repository root. Use a new checkout each time. The preparation script verifies the exact upstream commit `c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6` and refuses tracked or untracked changes.

```powershell
git clone --config core.autocrlf=false --depth 1 --branch v3.1.1 https://github.com/rabbitstack/fibratus.git ../fibratus-lab
if ($LASTEXITCODE) { throw 'Clone failed' }
./native/prepare.ps1 -Upstream ../fibratus-lab
Set-Location ../fibratus-lab
go test -mod=readonly -count=1 ./internal/panoptic/...
if ($LASTEXITCODE) { throw 'Native tests failed' }
go build -mod=readonly -ldflags "-X github.com/rabbitstack/fibratus/cmd/fibratus/app.version=3.1.1 -X github.com/rabbitstack/fibratus/cmd/fibratus/app.commit=c6dc23e-panoptic" -o panoptic-fibratus.exe ./cmd/fibratus
if ($LASTEXITCODE) { throw 'Build failed' }
./panoptic-fibratus.exe version
```

[Windows CI](../.github/workflows/native.yml) uses the same preparation, synthetic event tests and compile checks. The build omits optional upstream build tags and produces an unsigned executable for evaluation. It does not package the upstream configuration, rules or supporting files. Keep the upstream license and notices with any redistribution. A Windows lab exercise with live ETW, networking and alerts is still required before operational use.

## Opt in and verify

1. On an isolated test VM with **no other Fibratus instance running**, prepare a dedicated, reviewed [Fibratus configuration and local rules](../docs/FIBRATUS_SETUP.md). Keep the stock installation and its binary intact. Use normal run mode with the local rules engine enabled. Forwarding mode, capture, replay and filaments do not load this listener.
2. [Enroll the test host](../docs/ENDPOINT_ONBOARDING.md) in detection mode with its own credential and actual Windows hostname. Use one HTTP output with JSON, POST, Basic username `panoptic`, the enrollment token as password and exactly `https://<receiver>/api/v1/ingest`. Allow outbound POST to `/api/v1/sensor/sync` at that same origin. The sync client uses Windows certificate trust and standard Go proxy settings. HTTP output-specific CA files and proxy credentials do not carry over. Keep certificate verification enabled.
3. Restrict the entire configuration directory to trusted administrators and the sensor identity. The identity needs write access to persist rules. Protect the executable and rule files against untrusted writes. The cache can affect detections. Its SHA-256 digest checks integrity and does not authenticate a publisher.
4. In authorized elevated PowerShell, adapt the absolute configuration path below. Create an empty, regular marker file next to the config. The marker is checked at startup. Use only in a lab that permits the reviewed local build.

```powershell
$cfg = (Resolve-Path 'C:\PanopticLab\Config\fibratus.yml').Path
$marker = Join-Path (Split-Path -Parent $cfg) 'panoptic.enabled'
New-Item -Path $marker -ItemType File -ErrorAction Stop
./panoptic-fibratus.exe run --config-file $cfg
```

5. Publish a [policy](../docs/POLICIES.md) with the following low-severity condition and assign it to just this test host. In **Deployments**, select that host and choose **Follow latest published revision**. Wait for the sensor to report the applied digest, then open a new Notepad process. Check the local sender and Panoptic for the managed rule name and `panoptic.rule.id`. Confirm that an existing local alert still works.

```text
evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
```

## What the sensor accepts

The listener supports up to 64 alert-only rules. Each condition starts with an exact `CreateProcess` or `TerminateProcess` event name and joins one to seven process predicates with `and`. Fields are `ps.name`, `ps.parent.name`, `ps.exe` and `ps.cmdline`. Operators are `=`, `~=`, `contains` and `icontains`. [Input validation](client/client.go) limits string literals and labels. A native syntax tree check rejects other scopes, functions and macros. Remote actions, arbitrary YAML, scripts and executable updates are unsupported.

Local matches take priority. The first matching managed rule supplies the primary alert when no local rule has claimed the event. Existing upstream event exclusions, filters and local actions still apply. Enabling this listener can increase the volume of process events sent to the receiver.

The sensor restores a validated cache from the same host and origin, polls at startup and about once a minute, then acknowledges changes. It compiles the entire candidate and writes `panoptic-cache.json` before swapping the active rules. A compile error, explicitly excluded event type, failed cache write or transport failure leaves the previous set in place. Local detection continues throughout. Cached rules can remain active offline indefinitely.

## Roll back

In **Deployments**, select **Disable delivery and clear managed rules** and wait for the connected host to report **Cleared**. This clears only managed rules. For local rollback, exit the lab process, move the marker out of the configuration directory and restart with the original configuration. Archive the cache securely before re-enrolling or changing credentials, since restoring the same origin and hostname could otherwise reactivate an old assignment. In a disconnected lab, removing the marker and restarting works without contacting Panoptic.
