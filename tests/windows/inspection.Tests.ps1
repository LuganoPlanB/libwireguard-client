# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'Inspection.psm1') -Force
$passed = 0
$failed = 0
function Test-InspectionCase {
    param([string] $Case, [string] $Headers, [string] $Directives, [string] $Imports,
          [string] $Configuration, [string] $Reject)
    try {
        try {
            $null = Test-WgcAbiInspection $Headers $Headers $Directives $Imports $Configuration
        } catch {
            if ($Reject -and $_.Exception.Message.Contains($Reject)) {
                $script:passed++; Write-Output "PASS $Case"; return
            }
            throw
        }
        if ($Reject) { throw "Expected $Reject rejection" }
        $script:passed++; Write-Output "PASS $Case"
    } catch { $script:failed++; Write-Output "FAIL ${Case}: $($_.Exception.Message)" }
}
$headers = '8664 machine (x64)'
$release = '/DEFAULTLIB:LIBCMT /DEFAULTLIB:"LIBCPMT" /DEFAULTLIB:OLDNAMES /FAILIFMISMATCH:"RuntimeLibrary=MT_StaticRelease"'
$debug = '/DEFAULTLIB:LIBCMTD /DEFAULTLIB:"LIBCPMTD" /DEFAULTLIB:OLDNAMES /FAILIFMISMATCH:"RuntimeLibrary=MTd_StaticDebug"'
Test-InspectionCase release $headers $release 'KERNEL32.dll' Release ''
Test-InspectionCase debug $headers $debug 'KERNEL32.dll' Debug ''
Test-InspectionCase x86 '14C machine (x86)' $release 'KERNEL32.dll' Release 'WGC_ABI_MACHINE'
Test-InspectionCase mixed-machine "$headers`nAA64 machine (ARM64)" $release 'KERNEL32.dll' Release 'WGC_ABI_MACHINE'
Test-InspectionCase missing-machine '' $release 'KERNEL32.dll' Release 'WGC_ABI_MACHINE'
Test-InspectionCase wrong-crt $headers $debug 'KERNEL32.dll' Release 'WGC_ABI_CRT'
Test-InspectionCase dynamic-crt $headers "$release /DEFAULTLIB:MSVCRT" 'KERNEL32.dll' Release 'WGC_ABI_CRT'
Test-InspectionCase missing-static-directives $headers '' 'KERNEL32.dll' Release 'WGC_ABI_CRT'
Test-InspectionCase dynamic-runtime-import $headers $release "KERNEL32.dll`nVCRUNTIME140.dll" Release 'WGC_ABI_IMPORT'
Test-InspectionCase unexpected-import $headers $release "KERNEL32.dll`nprivate.dll" Release 'WGC_ABI_IMPORT'
Test-InspectionCase missing-imports $headers $release '' Release 'WGC_ABI_IMPORT'
foreach ($missingArtifact in @('library', 'client')) {
    try {
        $libraryHeaders = if ($missingArtifact -eq 'library') { '' } else { $headers }
        $clientHeaders = if ($missingArtifact -eq 'client') { '' } else { $headers }
        $rejected = $false
        try { $null = Test-WgcAbiInspection $libraryHeaders $clientHeaders $release 'KERNEL32.dll' Release }
        catch {
            if (-not $_.Exception.Message.Contains("missing $missingArtifact COFF machine")) { throw }
            $rejected = $true
        }
        if (-not $rejected) { throw "Expected independent $missingArtifact machine rejection" }
        $passed++; Write-Output "PASS missing-$missingArtifact-machine-independent"
    } catch { $failed++; Write-Output "FAIL missing-$missingArtifact-machine-independent: $($_.Exception.Message)" }
}
function Test-CommandCase {
    param([string] $Case, [string] $Flags, [string] $Configuration, [string] $Reject)
    try {
        $commands = @(
            @{ file = 'probe.cpp'; command = "cl $Flags -std:c++20" },
            @{ file = 'consumer.cpp'; command = "cl $Flags -std:c++20" },
            @{ file = 'consumer.c'; command = "cl $Flags -std:c17" }
        )
        if ($Case -eq 'wrong-language') { $commands[2].command = 'cl /MT -std:c11' }
        if ($Case -eq 'missing-unit') { $commands = $commands[0..1] }
        try { Test-WgcAbiCommands $commands $Configuration } catch {
            if ($Reject -and $_.Exception.Message.Contains($Reject)) {
                $script:passed++; Write-Output "PASS $Case"; return
            }
            throw
        }
        if ($Reject) { throw "Expected $Reject rejection" }
        $script:passed++; Write-Output "PASS $Case"
    } catch { $script:failed++; Write-Output "FAIL ${Case}: $($_.Exception.Message)" }
}
Test-CommandCase slash-release '/MT' Release ''
Test-CommandCase dash-release '-MT' Release ''
Test-CommandCase dash-debug '-MTd' Debug ''
Test-CommandCase mixed-crt '/MT -MD' Release 'WGC_ABI_COMMAND'
Test-CommandCase wrong-language '/MT' Release 'WGC_ABI_COMMAND'
Test-CommandCase missing-unit '/MT' Release 'WGC_ABI_COMMAND'
Write-Output "RESULT executed=$($passed + $failed) passed=$passed failed=$failed skipped=0"
if ($failed) { exit 1 }
