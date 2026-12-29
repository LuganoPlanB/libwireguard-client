# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Library)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
Add-Type -Path (Join-Path $root 'cmake/windows/CoffNamespace.cs')
$header=Get-Content (Join-Path $root 'include/wireguard_client.h') -Raw
$expected=@([regex]::Matches($header,'(?m)^(?:wgc_error|void) (wgc_[a-z0-9_]+)\s*\(') | ForEach-Object {$_.Groups[1].Value} | Sort-Object -Unique)
$bridges=@(foreach($name in @('bind_bridge.h','packets_bridge.h','engine_bridge.h')) {
    $text=Get-Content (Join-Path $root "src/$name") -Raw
    [regex]::Matches($text,'(?m)^(?:int|void)\s*\*?\s*(wgc_[a-z0-9_]+)\s*\(') | ForEach-Object {$_.Groups[1].Value}
})
if($bridges.Count -ne 10){throw 'Private bridge inventory changed'}
$actual=@([WgcCoffNamespace]::DefinitionNames(@($Library)) | Where-Object {$_ -cmatch '^wgc_[a-z0-9_]+$' -and $_ -cnotmatch '^wgc_private_' -and $_ -cnotin $bridges} | Sort-Object -Unique)
if($expected.Count -ne 21 -or @(Compare-Object $expected $actual).Count){throw 'Public C API definition set differs from header'}
foreach($name in $expected){if([WgcCoffNamespace]::DefinitionCount(@($Library),$name) -ne 1){throw "Duplicate/missing public API $name"}}
Write-Output 'RESULT public-api names=21 unique=21'
