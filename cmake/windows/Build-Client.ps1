# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $VendorsFile,
      [Parameter(Mandatory)][string] $ConsumersFile,
      [Parameter(Mandatory)][string] $Library,
      [Parameter(Mandatory)][string] $Librarian)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$vendors=@(Get-Content -LiteralPath $VendorsFile -Raw | ConvertFrom-Json)
$namespace="$Library.namespace"
if(Test-Path -LiteralPath $namespace){Remove-Item -LiteralPath $namespace -Recurse -Force}
$consumers=@(Get-Content -LiteralPath $ConsumersFile -Raw | ConvertFrom-Json)
& (Join-Path $PSScriptRoot 'Namespace-Coff.ps1') -Inputs $vendors -OutputDirectory $namespace
$members=[WgcCoffNamespace]::Consumers($vendors,$consumers,$namespace,$true)
$members | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $namespace 'consumers/inventory.json')
& (Join-Path $PSScriptRoot 'Assemble-Coff.ps1') -VendorInputs $vendors -ConsumerInputs $consumers `
    -NamespaceDirectory $namespace -Library $Library -Librarian $Librarian
$clockDefinitions=[WgcCoffNamespace]::DefinitionCount(@($Library),'wgc_private_sys_now')
if($clockDefinitions -ne 1){throw 'WGC_CLIENT_CLOCK: expected exactly one private sys_now definition'}
Write-Output 'COFF client clock-definitions=1'
