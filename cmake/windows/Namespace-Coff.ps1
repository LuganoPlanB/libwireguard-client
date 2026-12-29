# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([ValidateSet('Build','Audit')][string] $Action='Build',
      [Parameter(Mandatory)][string[]] $Inputs,
      [Parameter(Mandatory)][string] $OutputDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not ('WgcCoffNamespace' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'CoffNamespace.cs') }
$members=if($Action -eq 'Build') {
    [WgcCoffNamespace]::Build($Inputs,$OutputDirectory)
} else { [WgcCoffNamespace]::Audit($Inputs,$OutputDirectory) }
$members | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutputDirectory 'inventory.json')
Write-Output "COFF members=$($members.Count) definitions=$(($members.Definitions | Measure-Object -Sum).Sum) references=$(($members.References | Measure-Object -Sum).Sum) metadata=preserved"
