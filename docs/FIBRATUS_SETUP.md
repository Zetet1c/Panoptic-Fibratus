# Configure Fibratus 3.1.1 on Windows 11

For guided installation and existing-host adoption use [Sensor enrollment](ENROLLMENT.md). The instructions below are for manual installation.

These instructions target the default 64-bit MSI layout on a Windows 11 lab VM. The [compatibility review](FIBRATUS_ARCHITECTURE.md) covers source and schema checks. **Live Windows validation remains outstanding.** Plan a maintenance window for restarts. Keep local detection rules and local alert senders available when Panoptic is unreachable.

## Install or check the existing sensor

For a new VM, download [fibratus-3.1.1-amd64.msi](https://github.com/rabbitstack/fibratus/releases/download/v3.1.1/fibratus-3.1.1-amd64.msi) from the [published release](https://github.com/rabbitstack/fibratus/releases/tag/v3.1.1). Verify the digest against the release and check the Authenticode signature and publisher. From elevated 64-bit PowerShell in the download directory, run the following checks.

```powershell
$msi = (Resolve-Path .\fibratus-3.1.1-amd64.msi).Path
$expected = 'd30003c8b7631d204e5b293965d3bf8e0f0f80f99ca0141f90782e39279b48f2'
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $expected) { throw 'Unexpected MSI digest' }
$signature = Get-AuthenticodeSignature $msi
if ($signature.Status -ne 'Valid') { throw 'Invalid MSI signature' }
$signature.SignerCertificate.Subject
```

If the publisher is trusted, double-click the verified MSI and follow the wizard. The [installer](https://github.com/rabbitstack/fibratus/blob/v3.1.1/build/msi/fibratus.wxs) registers and starts the Fibratus service as LocalSystem. Upstream rules can include response actions. Assess stock behavior in an isolated VM before broader rollout. Panoptic adds no endpoint service.

For an existing installation skip the MSI. Back up customizations before any version change. Verify the version, actual paths and service account. Adapt the remaining steps to any non-default paths or service configuration.

```powershell
$root = "$env:ProgramFiles\Fibratus"
$exe = "$root\Bin\fibratus.exe"
$cfg = "$root\Config\fibratus.yml"
& $exe version
Get-CimInstance Win32_Service -Filter "Name='Fibratus'" | Select-Object State,StartName,PathName
Get-Item -LiteralPath $cfg
```

## Trust the receiver and enroll

Follow [endpoint onboarding](ENDPOINT_ONBOARDING.md) to provision a unique fragment. Use a certificate with the correct DNS name and a chain trusted by the Windows machine. For a private CA, verify the public root through a trusted channel before using the [machine certificate import procedure](INSTALLATION.md#example-for-a-private-lab). Never disable certificate verification. No inbound Windows firewall exception is needed.

From the sensor, replace the example DNS name and check HTTPS with an unauthenticated empty request. A **401** response from Panoptic confirms that the TLS connection and route work and that authentication is required. This request submits no events. A proxy restricted to sensor traffic can deny the health page by design.

```powershell
curl.exe -i -H "Content-Type: application/json" --data "[]" https://panoptic.home.arpa/api/v1/ingest
```

## Prepare a candidate

Use elevated PowerShell. Keep the same window open throughout. The generated YAML contains a plaintext password. Before using it, restrict the active config, candidate, backups and downloaded file to administrators and the service identity using **Properties → Security → Advanced**. Review inherited read access carefully. The default service identity is SYSTEM. Keep a secure copy of the original permissions. Restrict the containing folder as well if your editor replaces files when saving. Do not print file contents to shared logs.

```powershell
$stamp = Get-Date -Format yyyyMMddHHmmss
$backup = "$cfg.$stamp.bak"
$candidate = "$cfg.$stamp.candidate.yml"
if ((Test-Path $backup) -or (Test-Path $candidate)) { throw 'Choose fresh paths' }
Copy-Item -LiteralPath $cfg -Destination $backup -ErrorAction Stop
Copy-Item -LiteralPath $cfg -Destination $candidate -ErrorAction Stop
icacls.exe $cfg
icacls.exe $backup
icacls.exe $candidate
```

Open the candidate in an elevated text editor. Merge each generated key into its matching section. Keep existing rule and macro paths, event settings and alert senders. Avoid duplicate sections, especially the existing `output.http` block. The following illustrates the detection fragment. **Use the actual password and address from the console download.**

```yaml
forward: false
event:
  serialize-envs: false
filters:
  rules:
    enabled: true
output:
  console:
    enabled: false
  http:
    enabled: true
    endpoints:
      - https://panoptic.home.arpa/api/v1/ingest
    method: POST
    serializer: json
    enable-gzip: true
    timeout: 3s
    username: panoptic
    password: '<unique password from the generated file>'
```

- Keep HTTP as the **only enabled output**. If the existing installation forwards to another destination, coordinate the change before proceeding. Switching outputs replaces that delivery path. Multiple URLs distribute batches among workers.
- Keep `alertsenders.eventlog.enabled: true` for the local test. This is separate from `output.eventlog`. Check that there is at least one enabled, valid local rule. Avoid credentials in custom headers because upstream logs configuration at startup.
- For a raw-only lab enrollment use its generated fragment instead. It sets `forward: true` and omits the `filters` block. Keep existing rule files for rollback. The service skips local detection in this mode.

For the detection test, add the [Notepad test rule](DETECTION_RULES.md#a-local-pipeline-check) as a new file named `panoptic-notepad.yml` in the configured rules directory, normally `C:\Program Files\Fibratus\Rules`. Confirm the active path glob includes it. Alternatively use a [policy export](POLICIES.md) with the same rule and merge its path into this candidate. Avoid duplicate rule IDs. Keep all rule directories writable only by trusted administrators. Save and close the candidate before validation.

## Validate, approve and apply

```powershell
& $exe rules validate --config-file $candidate
if ($LASTEXITCODE -ne 0) { throw 'Keep the running configuration and correct the candidate' }
```

Check the printed paths, including the test rule. Review all warnings. Missing ATT&CK labels on this benign test are expected. Native validation checks configuration structure and rule expressions. It cannot verify network delivery. Review any service-specific overrides. Only after approving the changes, explicitly install the reviewed candidate and restart.

```powershell
Copy-Item -LiteralPath $candidate -Destination $cfg -Force -ErrorAction Stop
icacls.exe $cfg
Restart-Service -Name Fibratus -ErrorAction Stop
Get-Service -Name Fibratus
& $exe stats
```

## Verify the first event

Close Notepad after saving any work. Launch a fresh process, allow the batch to flush and check for a local alert on the detection host.

```powershell
$start = Get-Date
Start-Process notepad.exe
Start-Sleep -Seconds 5
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Fibratus'; StartTime=$start} |
    Select-Object -First 5 TimeCreated,Id,Message
```

Look for **Notepad process created** locally and in **Detection feed** on the enrolled host. Check the reported timestamp, process and original JSON. Click **Verify connection** in the onboarding dialog. Remove the temporary rule from the active glob after testing, validate the remaining rule set and restart during an approved window. For a raw lab host, check **Event explorer** for fresh process events instead. No local rule alert is expected there.

If nothing arrives, inspect `$root\Logs\fibratus.log` locally. Check certificate trust, service account network access and proxy permissions. HTTP 401 suggests a missing or rotated credential. HTTP 403 can mean a proxy denial or mismatched host. HTTP 422 can mean an unmarked batch in detection mode. Check actual rule loading and avoid assuming a quiet host is offline. Fibratus has no durable replay for failed HTTP publishes. Compare local and received events after any outage. See [limitations](FIBRATUS_ARCHITECTURE.md).

## Restore if needed

Move any newly added test rule outside the configured globs, restore previous rule files if changed and validate the original settings. The backup extension is `.bak`, so copy it to a fresh YAML path for the native check. If you rotated credentials, update the restored candidate with a valid replacement before proceeding.

```powershell
$rollback = "$cfg.$stamp.restore.yml"
if (Test-Path $rollback) { throw 'Choose a fresh restore path' }
Copy-Item -LiteralPath $backup -Destination $rollback -ErrorAction Stop
& $exe rules validate --config-file $rollback
if ($LASTEXITCODE -ne 0) { throw 'Review the restored configuration before applying' }
Copy-Item -LiteralPath $rollback -Destination $cfg -Force -ErrorAction Stop
Restart-Service -Name Fibratus -ErrorAction Stop
Get-Service -Name Fibratus
```

Confirm local operation and the original output path. Retain only protected backups. Remove unneeded transfer and staging copies using your organization's data handling procedures.
