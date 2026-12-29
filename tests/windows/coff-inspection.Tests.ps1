# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'CoffInspection.psm1') -Force
$passed=0;$failed=0
function Check([string] $Name,[scriptblock] $Body,[switch] $Reject) {
    try {
        $rejected=$false
        try { & $Body } catch { if(-not $Reject -or $_.Exception.Message -notmatch 'WGC_COFF_(CRT|CLIENT):'){throw};$rejected=$true }
        if($Reject -and -not $rejected){throw 'Invalid candidate accepted'}
        $script:passed++;Write-Output "PASS $Name"
    } catch { $script:failed++;Write-Output "FAIL ${Name}: $($_.Exception.Message)" }
}
foreach($configuration in @('Debug','Release')) {
    $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
    foreach($prefix in @('/','-')) {
        Check "valid-$configuration-$prefix" {Test-WgcCoffCommand "cl $prefix$crt /c source.c" $configuration}
    }
    $other=if($configuration -eq 'Debug'){'MT'}else{'MTd'}
    Check "wrong-config-$configuration" {Test-WgcCoffCommand "cl /$other" $configuration} -Reject
    Check "duplicate-$configuration" {Test-WgcCoffCommand "cl /$crt -$crt" $configuration} -Reject
    Check "mixed-static-$configuration" {Test-WgcCoffCommand "cl /$crt /$other" $configuration} -Reject
    Check "dynamic-slash-$configuration" {Test-WgcCoffCommand "cl /$crt /MD" $configuration} -Reject
    Check "dynamic-dash-$configuration" {Test-WgcCoffCommand "cl /$crt -MDd" $configuration} -Reject
    Check "wrong-case-$configuration" {Test-WgcCoffCommand "cl /$($crt.ToLowerInvariant())" $configuration} -Reject
    Check "wrong-case-extra-$configuration" {Test-WgcCoffCommand "cl /$crt /md" $configuration} -Reject
    Check "missing-$configuration" {Test-WgcCoffCommand 'cl /c source.c' $configuration} -Reject
    $library=if($configuration -eq 'Debug'){'LIBCMTD'}else{'LIBCMT'}
    $directives=" /DEFAULTLIB:$library /DEFAULTLIB:OLDNAMES /DEFAULTLIB:advapi32.lib /DEFAULTLIB:uuid.lib"
    Check "directives-valid-$configuration" {Test-WgcCoffDirectives $directives $configuration}
    Check "directives-quoted-$configuration" {Test-WgcCoffDirectives " -defaultlib:`"$library.lib`" /DEFAULTLIB:uuid" $configuration}
    Check "directives-dynamic-$configuration" {Test-WgcCoffDirectives "$directives /DEFAULTLIB:MSVCRT" $configuration} -Reject
    Check "directives-foreign-$configuration" {Test-WgcCoffDirectives "$directives /DEFAULTLIB:unapproved.lib" $configuration} -Reject
    Check "directives-wrong-config-$configuration" {Test-WgcCoffDirectives $directives $(if($configuration -eq 'Debug'){'Release'}else{'Debug'})} -Reject
    Check "directives-missing-$configuration" {Test-WgcCoffDirectives '/DEFAULTLIB:OLDNAMES' $configuration} -Reject
}
$header=' 8664 machine (x64)'
$imports="    KERNEL32.dll`n        10 CreateThread`n    ADVAPI32.dll`n        20 SystemFunction036`n    WS2_32.dll`n        20 inet_ntop`n        Ordinal    15"
$proof='15 E 00015000 ntohs'
$map="0001:00000000 __imp_inet_ntop 0000000140000000 ws2_32:WS2_32.dll`n0001:00000000 __imp_ntohs 0000000140000000 ws2_32:WS2_32.dll`n"
foreach($name in @('wgc_private_wg_device_new','wgc_private_lwip_init','wgc_private_sodium_init','wgc_private_sys_now','probe_device_new','probe_stack','probe_layout')) {
    $map+="0001:00000000 $name 0000000140000000 f wgc_coff_bundle:g00_m0000.obj`n"
}
foreach($name in @('wg_init','lwip_init','sodium_init','sys_now','probe_collision')) {
    $map+="0001:00000000 $name 0000000140000000 f coff_collision:collision.c.obj`n"
}
Check client-valid {$null=Test-WgcCoffClient $header $imports $map $proof}
Check client-named-ntohs {$null=Test-WgcCoffClient $header ($imports -replace 'Ordinal    15','21 ntohs') $map ''}
Check client-missing-machine {$null=Test-WgcCoffClient '' $imports $map $proof} -Reject
Check client-wrong-machine {$null=Test-WgcCoffClient ($header -replace '8664','14C') $imports $map $proof} -Reject
Check client-dynamic-runtime {$null=Test-WgcCoffClient $header ($imports+"`n    MSVCRT.dll") $map $proof} -Reject
Check client-driver {$null=Test-WgcCoffClient $header ($imports+"`n    WINTUN.dll") $map $proof} -Reject
Check client-host-socket {$null=Test-WgcCoffClient $header ($imports+"`n        31 socket") $map $proof} -Reject
Check client-host-resolver {$null=Test-WgcCoffClient $header ($imports+"`n        31 getaddrinfo") $map $proof} -Reject
Check client-missing-ordinal-proof {$null=Test-WgcCoffClient $header $imports $map ''} -Reject
Check client-wrong-ordinal-proof {$null=Test-WgcCoffClient $header $imports $map ($proof -replace 'ntohs','htons')} -Reject
Check client-missing-private-entry {$null=Test-WgcCoffClient $header $imports ($map -replace 'wgc_private_sys_now','unrelated') $proof} -Reject
Check client-raw-vendor-archive {$null=Test-WgcCoffClient $header $imports ($map -replace 'wgc_coff_bundle:','libsodium:') $proof} -Reject
Check client-collision-origin {$null=Test-WgcCoffClient $header $imports ($map -replace 'coff_collision:','untrusted:') $proof} -Reject
Check client-missing-link-helper {$null=Test-WgcCoffClient $header $imports ($map -replace '__imp_ntohs','unrelated') $proof} -Reject
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
