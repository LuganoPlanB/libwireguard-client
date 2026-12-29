# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$VendorsFile,[Parameter(Mandatory)][string]$ConsumersFile,
      [Parameter(Mandatory)][string]$NamespaceDirectory,[Parameter(Mandatory)][string]$Library,
      [Parameter(Mandatory)][string]$Librarian)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$vendors=@(Get-Content $VendorsFile -Raw | ConvertFrom-Json)
$consumers=@(Get-Content $ConsumersFile -Raw | ConvertFrom-Json)
if(Test-Path $NamespaceDirectory){Remove-Item $NamespaceDirectory -Recurse -Force}
& (Join-Path $root 'cmake/windows/Namespace-Coff.ps1') -Inputs $vendors -OutputDirectory $NamespaceDirectory
. (Join-Path $PSScriptRoot 'Observers.ps1')
foreach($consumer in $consumers){Assert-ContractObserver $consumer}
$members=[WgcCoffNamespace]::Consumers($vendors,$consumers,$NamespaceDirectory,$true)
$null=[WgcCoffNamespace]::Consumers($vendors,$consumers,$NamespaceDirectory,$false)
$objects=@($members | ForEach-Object {Join-Path $NamespaceDirectory "consumers/$($_.Output)"})
$response="$Library.rsp"
[IO.File]::WriteAllLines($response,@($objects | ForEach-Object {'"'+$_+'"'}),[Text.UTF8Encoding]::new($false))
& $Librarian /nologo /machine:x64 "/out:$Library" "@$response"
if($LASTEXITCODE -ne 0){throw 'Test-only consumer archive assembly failed'}
$null=[WgcCoffNamespace]::AuditFlat($Library,$objects)
$members | ConvertTo-Json -Depth 4 | Set-Content "$Library.inventory.json"
