# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

<#
.SYNOPSIS
Checks the native Windows x64 development environment without building the SDK.
.DESCRIPTION
Run from a fresh 64-bit PowerShell 7 process (pwsh.exe) with -NoProfile.
Activates Visual Studio for this process only, validates prerequisites and emits
an allowlisted JSON tool report. No installations or machine settings change.
#>
[CmdletBinding()]
param([string] $TargetArchitecture = 'x64')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
try {
    Import-Module (Join-Path $PSScriptRoot 'windows/Environment.psm1') -Force
    Initialize-WgcWindowsEnvironment -TargetArchitecture $TargetArchitecture |
        ConvertTo-Json -Depth 4
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
