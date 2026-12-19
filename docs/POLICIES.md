# Detection policies

A policy is a named collection of exact published rule revisions. An administrator or detection engineer can publish a policy. Group and endpoint assignments require an administrator. Forwarding mode, receiver address, credentials and CA settings belong to [endpoint onboarding](ENDPOINT_ONBOARDING.md) and stay out of shared policy exports.

## Build and assign

1. [Publish a rule](DETECTION_RULES.md), then open **Detection policies → New policy**. Supply a unique name and a description. Check the desired rules. Draft policies may be empty. Published policies require 1–256 published rules.
2. Publish the collection. The assigned rule versions are now pinned. Later rule changes require an explicit policy edit and **Update to v…**. Publishing a new draft leaves the previous publication available.
3. In **Host groups**, assign a published policy to a group. A specific policy assigned to an endpoint takes precedence. Check [Deployments](DEPLOYMENTS.md) before changing an assignment. A managed host following the latest revision retrieves the new target on its next poll.
4. For stock Fibratus, select the published ZIP on the policies page. The signed-in console downloads one local YAML file per UUID, including any explicitly disabled rules. A scoped polling key cannot download a ZIP.

The history selector shows prior revisions with author and time. Select a past revision to compare and restore it as a new publication. Re-export and deploy for stock installations. Managed followers retrieve eligible publications automatically. Restoring a rule alone leaves existing policy pins intact.

## Apply manually on Windows 11

Test in a lab first. These steps assume the default 64-bit MSI installation of Fibratus 3.1.1. See [Fibratus setup](FIBRATUS_SETUP.md) for the HTTP integration. A Windows runtime check is still required.

Use an elevated PowerShell window. Adjust the downloaded ZIP name. Stage each revision in a new protected directory and preserve your configuration.

```powershell
$root = "$env:ProgramFiles\Fibratus"
$cfg = "$root\Config\fibratus.yml"
$zip = "$HOME\Downloads\policy-1-v1.zip"
$revision = [IO.Path]::GetFileNameWithoutExtension($zip)
$dest = "$root\Panoptic\$revision"
$backup = "$cfg.$(Get-Date -Format yyyyMMddHHmmss).bak"
Copy-Item -LiteralPath $cfg -Destination $backup -ErrorAction Stop
if (Test-Path -LiteralPath $dest) { throw 'Use a fresh revision directory' }
Expand-Archive -LiteralPath $zip -DestinationPath $dest -ErrorAction Stop
Get-ChildItem -LiteralPath $dest -Filter *.yml
```

Inspect the files and permissions. In a copy of the active configuration, merge the relevant list entry into `filters.rules.from-paths`. Keep your existing rule and macro paths. Before changing implicit defaults, verify the directories used by the installed release. Remove only a superseded Panoptic revision path. Loading duplicate rule UUIDs fails native validation, including an unmodified rule already installed by Fibratus.

```yaml
filters:
  rules:
    enabled: true
    from-paths:
      - 'C:\Program Files\Fibratus\Rules\*.yml'
      - 'C:\Program Files\Fibratus\Panoptic\policy-1-v1\*.yml'
  macros:
    from-paths:
      - 'C:\Program Files\Fibratus\Rules\Macros\*.yml'
```

Create the candidate before editing it, then save it and run validation.

```powershell
$candidate = "$cfg.$revision.yml"
if (Test-Path -LiteralPath $candidate) { throw 'Candidate already exists' }
Copy-Item -LiteralPath $cfg -Destination $candidate -ErrorAction Stop
Start-Process notepad.exe -ArgumentList ('"' + $candidate + '"') -Wait
& "$root\Bin\fibratus.exe" rules validate --config-file $candidate
if ($LASTEXITCODE -ne 0) { throw 'Validation failed. Keep the current configuration.' }
```

Read the output and confirm the intended rule paths were actually loaded. Review all warnings. If approved, during a maintenance window explicitly apply the candidate and restart the MSI service. A restart briefly interrupts monitoring.

```powershell
Copy-Item -LiteralPath $candidate -Destination $cfg -Force -ErrorAction Stop
Restart-Service -Name Fibratus -ErrorAction Stop
Get-Service -Name Fibratus
```

Confirm service logs, local detections and receipt in Panoptic. To recover from an unsuccessful change, restore the known-good configuration and restart the service again.

```powershell
Copy-Item -LiteralPath $backup -Destination $cfg -Force -ErrorAction Stop
Restart-Service -Name Fibratus -ErrorAction Stop
```

## Why local files

The [native loader](https://github.com/rabbitstack/fibratus/blob/v3.1.1/pkg/config/filters.go) accepts individual rule URLs using a plain HTTP client with no configurable request headers in this path. A failed fetch can interrupt loading. Local, reviewed files keep detection independent of Panoptic availability and avoid public rule hosting. Export history records downloads only. The [optional build](DEPLOYMENTS.md) reports its separate managed set. Local files stay under local control.
