# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
Set-StrictMode -Version Latest

function Test-WgcAbiInspection {
    param([string] $LibraryHeaders, [string] $ClientHeaders, [string] $Directives, [string] $Imports,
          [ValidateSet('Debug', 'Release')] [string] $Configuration)
    foreach ($artifact in @(@{ name = 'library'; headers = $LibraryHeaders },
                            @{ name = 'client'; headers = $ClientHeaders })) {
        $machines = [regex]::Matches($artifact.headers, '(?im)^\s*([0-9a-f]+) machine \([^\r\n]+\)\s*$')
        if ($machines.Count -eq 0) { throw "WGC_ABI_MACHINE: missing $($artifact.name) COFF machine" }
        foreach ($machine in $machines) {
            if ($machine.Groups[1].Value -ine '8664') { throw "WGC_ABI_MACHINE: expected x64 COFF only in $($artifact.name)" }
        }
    }
    $suffix = if ($Configuration -eq 'Debug') { 'd' } else { '' }
    $libraries = @([regex]::Matches($Directives, '(?i)[/-]DEFAULTLIB:(?:"([^"]+)"|([^\s]+))') | ForEach-Object {
        ($_.Groups[1].Value + $_.Groups[2].Value).ToLowerInvariant() -replace '\.lib$', ''
    })
    foreach ($required in @("libcmt$suffix", "libcpmt$suffix")) {
        if ($required -notin $libraries) { throw "WGC_ABI_CRT: missing $required directive" }
    }
    foreach ($library in $libraries) {
        if ($library -notin @("libcmt$suffix", "libcpmt$suffix", "libvcruntime$suffix", "libucrt$suffix", 'oldnames')) {
            throw "WGC_ABI_CRT: unexpected default library $library"
        }
    }
    $runtime = if ($Configuration -eq 'Debug') { 'MTd_StaticDebug' } else { 'MT_StaticRelease' }
    if ($Directives -notmatch [regex]::Escape("RuntimeLibrary=$runtime")) { throw 'WGC_ABI_CRT: missing static runtime mismatch directive' }
    $dlls = @([regex]::Matches($Imports, '(?im)^\s*([a-z0-9_.-]+\.dll)\s*$') |
        ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() } | Sort-Object -Unique)
    if ($dlls.Count -eq 0) { throw 'WGC_ABI_IMPORT: no DLL imports observed' }
    foreach ($dll in $dlls) {
        if ($dll -cne 'KERNEL32.DLL') { throw "WGC_ABI_IMPORT: unexpected DLL $dll" }
    }
    return $dlls
}
function Test-WgcAbiCommands {
    param([object[]] $Commands, [ValidateSet('Debug', 'Release')] [string] $Configuration)
    if ($Commands.Count -ne 3) { throw 'WGC_ABI_COMMAND: expected exactly three compiled units' }
    $expectedCrt = if ($Configuration -eq 'Debug') { 'MTd' } else { 'MT' }
    foreach ($command in $Commands) {
        $crtFlags = [regex]::Matches($command.command, '(?:^|\s)[/-](M[DT]d?)(?=\s|$)')
        if ($crtFlags.Count -eq 0) { throw 'WGC_ABI_COMMAND: missing CRT flag' }
        foreach ($flag in $crtFlags) {
            if ($flag.Groups[1].Value -cne $expectedCrt) { throw 'WGC_ABI_COMMAND: wrong CRT flag' }
        }
        $expectedStandard = if ($command.file.EndsWith('.c')) { 'c17' } else { 'c++20' }
        $standards = [regex]::Matches($command.command, '(?:^|\s)[/-]std:([^\s]+)')
        if ($standards.Count -ne 1 -or $standards[0].Groups[1].Value -cne $expectedStandard) {
            throw 'WGC_ABI_COMMAND: wrong language standard'
        }
    }
}
Export-ModuleMember -Function Test-WgcAbiInspection, Test-WgcAbiCommands
