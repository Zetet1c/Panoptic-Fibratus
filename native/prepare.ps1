# SPDX-License-Identifier: Apache-2.0
# Prepare a separate, clean checkout. No installed software is touched.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Upstream)
$ErrorActionPreference = 'Stop'
$pin = 'c6dc23e4a73ca45dcfaa837d3ed0a27d1186ecb6'
$repo = (Resolve-Path -LiteralPath $Upstream).Path
$head = git -C $repo rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $head -ne $pin) { throw "Expected Fibratus 3.1.1 at $pin" }
$changes = git -C $repo status --porcelain
if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Use a clean, dedicated Fibratus source checkout.' }
$target = Join-Path $repo 'internal/panoptic'
if (Test-Path -LiteralPath $target) { throw "Refusing to overwrite $target" }
$patch = Join-Path $PSScriptRoot 'bootstrap.patch'
$client = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'client') -File -Filter '*.go'
if (-not $client) { throw 'Missing Panoptic client sources' }
git -C $repo apply --check $patch
if ($LASTEXITCODE -ne 0) { throw 'Patch does not match checkout' }
New-Item -ItemType Directory -Path $target | Out-Null
$sub = New-Item -ItemType Directory -Path (Join-Path $target 'client')
$client | Copy-Item -Destination $sub.FullName
Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.go' | Copy-Item -Destination $target
git -C $repo apply $patch
if ($LASTEXITCODE -ne 0) { throw 'Patch failed. Discard this disposable checkout.' }
Write-Output "Prepared optional Panoptic sources in $repo"
