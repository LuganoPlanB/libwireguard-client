# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([ValidateSet('Build','Audit','Consume')][string] $Action='Build',
      [Parameter(Mandatory)][string] $Engine,
      [Parameter(Mandatory)][string] $Stack,
      [Parameter(Mandatory)][string] $Sodium,
      [Parameter(Mandatory)][string] $Clock,
      [Parameter(Mandatory)][string] $OutputDirectory,
      [string] $Bridge,
      [string] $AdditionalConsumersFile)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$vendorAction=if($Action -eq 'Consume'){'Audit'}else{$Action}
$inputs=@($Engine,$Stack,$Sodium,$Clock)
& (Join-Path $root 'cmake/windows/Namespace-Coff.ps1') -Action $vendorAction -Inputs $inputs -OutputDirectory $OutputDirectory
if($Bridge) {
    $consumers=@($Bridge)
    if($AdditionalConsumersFile){$consumers+=@(Get-Content $AdditionalConsumersFile -Raw | ConvertFrom-Json)}
    $members=[WgcCoffNamespace]::Consumers($inputs,$consumers,$OutputDirectory,($Action -eq 'Consume'))
    $members | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutputDirectory 'consumers/inventory.json')
    $names=[WgcCoffNamespace]::Names([WgcCoffNamespace]::ReadInputs($inputs))
    $object=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes((Join-Path $OutputDirectory "consumers/$($members[0].Output)")))
    $refs=@($object.Symbols | Where-Object { $_.External -and -not $_.Definition })
    foreach($symbol in $refs) {
        if($names.Contains($symbol.Name)){throw "WGC_COFF: unprefixed bridge reference $($symbol.Name)"}
    }
    foreach($required in @('wg_init','wg_device_new','wg_device_up','wg_device_close','wg_cleanup','sodium_version_string')) {
        if("wgc_private_$required" -cnotin $refs.Name){throw "WGC_COFF: missing bridge reference $required"}
    }
    Write-Output "COFF bridge references=$($refs.Count) namespace=matched"
}
