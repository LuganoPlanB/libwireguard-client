# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'EngineInspection.psm1') -Force
$passed=0; $failed=0
$header=' 8664 machine (x64)'
$directives='/DEFAULTLIB:LIBCMT /DEFAULTLIB:OLDNAMES /DEFAULTLIB:uuid.lib'
$symbols='000 00000000 SECT1 notype External | wg_init'
$imports="    KERNEL32.dll`n        10 CreateThread`n    WS2_32.dll`n        20 inet_ntop`n        Ordinal    15"
$stackImports="    KERNEL32.dll`n        10 GetTickCount64`n    ADVAPI32.dll`n        20 SystemFunction036"
$map="0001:000005e0 probe_device_up 00000001400015e0 f engine_bridge:bridge.c.obj`n0001:00001ad0 wg_device_new 0000000140002ad0 f wgc_windows_engine:wg_device.c.obj`n0002:00000300 __imp_inet_ntop 0000000140057300 ws2_32:WS2_32.dll`n0002:00000308 __imp_ntohs 0000000140057308 ws2_32:WS2_32.dll"
$stackMap="0001:00000210 lwip_init 0000000140001210 f wgc_windows_lwip:init.c.obj`n0001:00000310 probe_layout 0000000140001310 f layout.c.obj"
$exports='15 E 00015000 ntohs'
# Use the fixture proof by default; dedicated controls below remove or alter it.
function Inspect {
    param($Headers,$Imports,$Map,$Probe,[string] $Proof=$exports)
    Test-WgcEngineInspection $Headers $Imports $Map $Probe $Proof
}
function Check {
    param([string] $Name,[scriptblock] $Body,[string] $Diagnostic='')
    try {
        try { & $Body; if($Diagnostic){throw 'Expected rejection missing'} }
        catch {if(-not $Diagnostic -or $_.Exception.Message -notmatch $Diagnostic){throw}}
        $script:passed++;Write-Output "PASS $Name"
    }catch{$script:failed++;Write-Output "FAIL ${Name}: $($_.Exception.Message)"}
}
Check library-valid {Test-WgcEngineLibrary $header $directives $symbols Release @('wg_init')}
Check library-missing-headers {Test-WgcEngineLibrary '' $directives $symbols Release @('wg_init')} WGC_ENGINE_MACHINE
Check library-mixed-machine {Test-WgcEngineLibrary ($header+"`n 14C machine (x86)") $directives $symbols Release @('wg_init')} WGC_ENGINE_MACHINE
Check library-missing-directives {Test-WgcEngineLibrary $header '' $symbols Release @('wg_init')} WGC_ENGINE_CRT
Check library-dynamic-crt {Test-WgcEngineLibrary $header ($directives+' /DEFAULTLIB:MSVCRT') $symbols Release @('wg_init')} WGC_ENGINE_CRT
Check library-wrong-config {Test-WgcEngineLibrary $header $directives $symbols Debug @('wg_init')} WGC_ENGINE_CRT
Check library-missing-symbols {Test-WgcEngineLibrary $header $directives '' Release @('wg_init')} WGC_ENGINE_SYMBOL
Check library-missing-definition {Test-WgcEngineLibrary $header $directives $symbols Release @('sodium_init')} WGC_ENGINE_SYMBOL
Check vendor-loader {Test-WgcEngineLibrary $header $directives ($symbols+"`nUNDEF External | __imp_GetProcAddress") Release @('wg_init')} WGC_ENGINE_IMPORT
Check c-valid {$null=Inspect $header $imports $map engine_c}
Check cpp-valid {$null=Inspect $header $imports $map engine_cpp}
Check stack-valid {$null=Inspect $header $stackImports $stackMap engine_stack}
Check client-missing-headers {$null=Inspect '' $imports $map engine_c} WGC_ENGINE_MACHINE
Check client-missing-imports {$null=Inspect $header '' $map engine_c} WGC_ENGINE_IMPORT
Check driver-dll {$null=Inspect $header ($imports+"`n    WINTUN.dll") $map engine_c} WGC_ENGINE_IMPORT
Check unexpected-winsock {$null=Inspect $header ($imports+"`n       30 WSAEnumNetworkEvents") $map engine_c} WGC_ENGINE_IMPORT
Check ordinal-winsock {$null=Inspect $header ($imports+"`n       Ordinal 4") $map engine_c} WGC_ENGINE_IMPORT
Check missing-winsock-helper {$null=Inspect $header ($imports -replace '20 inet_ntop','') $map engine_c} WGC_ENGINE_IMPORT
Check stack-winsock {$null=Inspect $header $imports $stackMap engine_stack} WGC_ENGINE_IMPORT
Check resolver {$null=Inspect $header ($imports+"`n       31 getaddrinfo") $map engine_c} WGC_ENGINE_IMPORT
Check crt-loader {$null=Inspect $header ($imports -replace '10 CreateThread',"10 CreateThread`n        32 GetProcAddress") $map engine_c}
Check bind-map {$null=Inspect $header $imports ($map+"`nwg_bind_win.c.obj") engine_c} WGC_ENGINE_MAP
Check unrelated-map {$null=Inspect $header $imports ($map -replace 'probe_device_up','unrelated_symbol') engine_c} WGC_ENGINE_MAP
Check stack-missing-map-entry {$null=Inspect $header $stackImports ($stackMap -replace 'lwip_init','not_lwip_init') engine_stack} WGC_ENGINE_MAP
Check named-ntohs {$null=Inspect $header ($imports -replace 'Ordinal    15','21 ntohs') $map engine_c ''}
Check ordinal-missing-proof {$null=Inspect $header $imports $map engine_c ''} WGC_ENGINE_IMPORT
Check ordinal-wrong-export {$null=Inspect $header $imports $map engine_c '15 E 00015000 htons'} WGC_ENGINE_IMPORT
Check ordinal-wrong-number {$null=Inspect $header ($imports -replace 'Ordinal    15','Ordinal    16') $map engine_c} WGC_ENGINE_IMPORT
Check ordinal-ambiguous-proof {$null=Inspect $header $imports $map engine_c ($exports+"`n"+$exports)} WGC_ENGINE_IMPORT
Check missing-map-helper {$null=Inspect $header $imports ($map -replace '__imp_ntohs','other_symbol') engine_c} WGC_ENGINE_IMPORT
Check extra-map-helper {$null=Inspect $header $imports ($map+"`n0002:00000400 __imp_socket 0000000140057400 ws2_32:WS2_32.dll") engine_c} WGC_ENGINE_IMPORT
Check wrong-map-origin {$null=Inspect $header $imports ($map -replace 'ws2_32:WS2_32.dll','untrusted:WS2_32.dll') engine_c} WGC_ENGINE_IMPORT
$path=Join-Path ([IO.Path]::GetTempPath()) 'noisetun/src/device/wg_device.c'
$command=[pscustomobject]@{file=$path;command='cl /MT /std:c17 /experimental:c11atomics'}
Check sources-valid {Test-WgcEngineSources @($command) @($path) Release}
Check sources-missing {Test-WgcEngineSources @() @($path) Release} WGC_ENGINE_SOURCES
Check sources-extra {Test-WgcEngineSources @($command,$command) @($path) Release} WGC_ENGINE_SOURCES
$bad=Join-Path ([IO.Path]::GetTempPath()) 'noisetun/src/bind/wg_bind_win.c'
Check sources-host {Test-WgcEngineSources @([pscustomobject]@{file=$bad;command=$command.command}) @($bad) Release} WGC_ENGINE_SOURCES
Check sources-crt {Test-WgcEngineSources @($command) @($path) Debug} WGC_ENGINE_CRT
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
