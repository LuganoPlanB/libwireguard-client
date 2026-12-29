# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([ValidateSet('Build','Audit')][string] $Action='Build',
      [Parameter(Mandatory)][string] $InputsFile,
      [Parameter(Mandatory)][string] $NamespaceDirectory,
      [Parameter(Mandatory)][string] $Library,
      [string] $Librarian)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$inputs=Get-Content -LiteralPath $InputsFile -Raw | ConvertFrom-Json
& (Join-Path $PSScriptRoot 'Assemble-Coff.ps1') -Action $Action -VendorInputs @($inputs.vendors) `
    -ConsumerInputs @($inputs.consumers) -NamespaceDirectory $NamespaceDirectory -Library $Library -Librarian $Librarian
