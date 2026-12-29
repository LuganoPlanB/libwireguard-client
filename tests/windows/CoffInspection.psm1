# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
Set-StrictMode -Version Latest
function Test-WgcCoffCommand {
    param([string] $Command,[ValidateSet('Debug','Release')][string] $Configuration)
    $expected=if($Configuration -eq 'Debug'){'MTd'}else{'MT'}
    # MSVC accepts / and - prefixes. Its runtime option spelling is case
    # sensitive; recognize wrong-case attempts too, then reject them explicitly.
    $flags=[regex]::Matches($Command,'(?i)(?:^|\s)[/-](M[DT]d?)(?=\s|$)')
    if($flags.Count -ne 1 -or $flags[0].Groups[1].Value -cne $expected) {
        throw 'WGC_COFF_CRT: expected one matching static compiler runtime'
    }
}
function Test-WgcCoffDirectives {
    param([string] $Directives,[ValidateSet('Debug','Release')][string] $Configuration)
    $expected=if($Configuration -eq 'Debug'){'libcmtd'}else{'libcmt'}
    $defaults=@([regex]::Matches($Directives,'(?i)[/-]DEFAULTLIB:(?:"([^"]+)"|([^\s]+))') | ForEach-Object {
        ($_.Groups[1].Value+$_.Groups[2].Value).ToLowerInvariant() -replace '\.lib$',''
    })
    if($expected -cnotin $defaults){throw 'WGC_COFF_CRT: matching static library directive missing'}
    foreach($library in $defaults) {
        if($library -cnotin @($expected,'oldnames','advapi32','uuid')) {
            throw "WGC_COFF_CRT: unexpected default library $library"
        }
    }
}
function Test-WgcCoffClient {
    param([string] $Headers,[string] $Imports,[string] $Map,[string] $WinsockExports)
    $machines=@([regex]::Matches($Headers,'(?im)^\s*([0-9a-f]+) machine \('))
    if($machines.Count -ne 1 -or $machines[0].Groups[1].Value -cne '8664'){throw 'WGC_COFF_CLIENT: x64 image required'}
    $dlls=@([regex]::Matches($Imports,'(?im)^\s*([a-z0-9_.-]+\.dll)\s*$') | ForEach-Object {$_.Groups[1].Value.ToUpperInvariant()} | Sort-Object -Unique)
    if('KERNEL32.DLL' -cnotin $dlls -or 'WS2_32.DLL' -cnotin $dlls){throw 'WGC_COFF_CLIENT: missing system import observations'}
    foreach($dll in $dlls) {
        if($dll -cnotin @('KERNEL32.DLL','ADVAPI32.DLL','WS2_32.DLL','API-MS-WIN-CORE-SYNCH-L1-2-0.DLL')) {
            throw "WGC_COFF_CLIENT: unexpected imported DLL $dll"
        }
    }
    $winsock=@([regex]::Matches($Imports,'(?ims)^\s*WS2_32\.dll\s*\r?\n(.*?)(?=^\s*[a-z0-9_.-]+\.dll\s*$|^\s*Summary\s*$|\z)'))
    if($winsock.Count -ne 1){throw 'WGC_COFF_CLIENT: expected one Winsock observation'}
    $body=$winsock[0].Groups[1].Value
    $helpers=@([regex]::Matches($body,'(?im)^[ \t]*[0-9a-f]+[ \t]+([a-z_][a-z0-9_@]*)[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
    $ordinals=@([regex]::Matches($body,'(?im)^[ \t]*Ordinal[ \t]+([0-9]+)[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
    if($helpers.Count+$ordinals.Count -ne 2 -or @($helpers|Where-Object {$_ -ceq 'inet_ntop'}).Count -ne 1 -or
        @($helpers|Where-Object {$_ -cnotin @('inet_ntop','ntohs')}).Count){throw 'WGC_COFF_CLIENT: unexpected Winsock helper'}
    if($ordinals.Count) {
        $exports=@([regex]::Matches($WinsockExports,'(?im)^[ \t]*15[ \t]+[0-9a-f]+[ \t]+[0-9a-f]+[ \t]+([^\s]+)') | ForEach-Object {$_.Groups[1].Value})
        if($ordinals.Count -ne 1 -or $ordinals[0] -cne '15' -or $exports.Count -ne 1 -or $exports[0] -cne 'ntohs') {
            throw 'WGC_COFF_CLIENT: missing/mismatched native Winsock ordinal proof'
        }
    } elseif(@($helpers|Where-Object {$_ -ceq 'ntohs'}).Count -ne 1){throw 'WGC_COFF_CLIENT: missing ntohs'}
    $linked=@([regex]::Matches($Map,'(?im)^[ \t]*[0-9a-f]+:[0-9a-f]+[ \t]+(__imp_\w+)[ \t]+[^\r\n]*\bws2_32:WS2_32\.dll[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
    if(@(Compare-Object @('__imp_inet_ntop','__imp_ntohs') @($linked|Sort-Object)).Count){throw 'WGC_COFF_CLIENT: unexpected Winsock link origin'}
    if($Map -match '(?i)\b(?:wgc_windows_engine|wgc_windows_lwip|libsodium|engine_bridge):|wintun|tap-windows|libssl|libcrypto') {
        throw 'WGC_COFF_CLIENT: separate or excluded vendor dependency'
    }
    foreach($name in @('wgc_private_wg_device_new','wgc_private_lwip_init','wgc_private_sodium_init','wgc_private_sys_now','probe_device_new','probe_stack','probe_layout')) {
        if($Map -notmatch ('(?im)^\s*[0-9a-f]+:[0-9a-f]+\s+'+[regex]::Escape($name)+'\s+[^\r\n]*\bwgc_coff_bundle:[gc][0-9]+_m[0-9]+\.obj\s*$')) {
            throw "WGC_COFF_CLIENT: missing private bundle origin for $name"
        }
    }
    foreach($name in @('wg_init','lwip_init','sodium_init','sys_now','probe_collision')) {
        if($Map -notmatch ('(?im)^\s*[0-9a-f]+:[0-9a-f]+\s+'+[regex]::Escape($name)+'\s+[^\r\n]*\bcoff_collision:collision\.c\.obj\s*$')) {
            throw "WGC_COFF_CLIENT: missing application collision origin for $name"
        }
    }
    return $dlls
}
Export-ModuleMember -Function Test-WgcCoffCommand,Test-WgcCoffDirectives,Test-WgcCoffClient
