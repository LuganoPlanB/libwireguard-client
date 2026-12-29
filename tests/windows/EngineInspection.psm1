# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
Set-StrictMode -Version Latest
function Test-WgcEngineSources {
    param([object[]] $Commands, [string[]] $Sources, [ValidateSet('Debug','Release')] [string] $Configuration)
    $normalize = { param($Path) [IO.Path]::GetFullPath($Path).Replace('\','/').ToLowerInvariant() }
    $expected = @($Sources | ForEach-Object { & $normalize $_ } | Sort-Object)
    $actual = @($Commands | ForEach-Object { & $normalize $_.file } | Sort-Object)
    if ($expected.Count -eq 0 -or $expected.Count -ne @($expected | Sort-Object -Unique).Count -or
        @(Compare-Object $expected $actual).Count -ne 0) { throw 'WGC_ENGINE_SOURCES: missing, duplicate or unlisted compiled unit' }
    $crt = if ($Configuration -eq 'Debug') { 'MTd' } else { 'MT' }
    foreach ($command in $Commands) {
        $path = (& $normalize $command.file)
        if ($path -match '/noisetun/src/(bind|uapi|rwcancel|tunnel)/|/noisetun/src/tun/wg_tun_(?:windows|linux|darwin|channel|offload_linux)\.c$|/noisetun/src/platform/') {
            throw 'WGC_ENGINE_SOURCES: excluded host source'
        }
        $flags = [regex]::Matches($command.command, '(?:^|\s)[/-](M[DT]d?)(?=\s|$)')
        if ($flags.Count -ne 1 -or $flags[0].Groups[1].Value -cne $crt) { throw 'WGC_ENGINE_CRT: mismatched compiler runtime' }
        $standard = if ($path.EndsWith('.cpp')) { 'c++20' } else { 'c17' }
        if ($command.command -notmatch ('(?:^|\s)[/-]std:' + [regex]::Escape($standard) + '(?=\s|$)')) {
            throw 'WGC_ENGINE_LANGUAGE: wrong language standard'
        }
        if ($path -match '/noisetun/src/' -and $command.command -notmatch '/experimental:c11atomics') {
            throw 'WGC_ENGINE_ATOMICS: missing upstream MSVC atomics setting'
        }
        if ($command.command -match 'WG_USE_OPENSSL=1|WG_PLATFORM_COOP|WG_USE_IO_URING') { throw 'WGC_ENGINE_SOURCES: unexpected engine option' }
    }
}
function Test-WgcEngineCoff {
    param([string] $Headers)
    $machines=[regex]::Matches($Headers,'(?im)^\s*([0-9a-f]+) machine \(')
    if($machines.Count -eq 0 -or @($machines | Where-Object {$_.Groups[1].Value -ine '8664'}).Count -ne 0){
        throw 'WGC_ENGINE_MACHINE: expected x64 COFF observations for this artifact'
    }
}
function Test-WgcEngineLibrary {
    param([string] $Headers,[string] $Directives,[string] $Symbols,
          [ValidateSet('Debug','Release')] [string] $Configuration,[string[]] $RequiredSymbols)
    Test-WgcEngineCoff $Headers
    $suffix=if($Configuration -eq 'Debug'){'d'}else{''}
    $defaults=@([regex]::Matches($Directives,'(?i)[/-]DEFAULTLIB:(?:"([^"]+)"|([^\s]+))') | ForEach-Object {
        ($_.Groups[1].Value+$_.Groups[2].Value).ToLowerInvariant() -replace '\.lib$',''
    } | Sort-Object -Unique)
    if("libcmt$suffix" -notin $defaults){throw 'WGC_ENGINE_CRT: static C runtime missing in this library'}
    foreach($library in $defaults){
        if($library -notin @("libcmt$suffix","libcpmt$suffix","libvcruntime$suffix","libucrt$suffix",'oldnames','advapi32','uuid')){
            throw "WGC_ENGINE_CRT: unexpected default library $library"
        }
    }
    if(-not $RequiredSymbols -or $Symbols -notmatch '(?im)\bExternal\s+\|'){
        throw 'WGC_ENGINE_SYMBOL: missing library symbol observations'
    }
    foreach($symbol in $RequiredSymbols){
        if($Symbols -notmatch ('(?im)^.*\bSECT\w+[^\r\n]*\bExternal\s+\|\s*'+[regex]::Escape($symbol)+'\s*$')){
            throw "WGC_ENGINE_SYMBOL: missing library definition $symbol"
        }
    }
    if($Symbols -match '(?im)UNDEF[^\r\n]*\|\s*(?:__imp_)?(?:LoadLibrary\w*|GetProcAddress|socket|bind|connect|sendto|recvfrom|WSAStartup|WSACleanup|WSASocket\w*|WSASend\w*|WSARecv\w*|getaddrinfo|GetAddrInfo\w*|gethostbyname)\s*$'){
        throw 'WGC_ENGINE_IMPORT: vendor loader or host networking reference'
    }
}
function Test-WgcEngineInspection {
    param([string] $Headers,[string] $Imports,[string] $Map,
          [ValidateSet('engine_c','engine_cpp','engine_stack')] [string] $Probe,[string] $WinsockExports='')
    Test-WgcEngineCoff $Headers
    $dlls=@([regex]::Matches($Imports,'(?im)^\s*([a-z0-9_.-]+\.dll)\s*$') | ForEach-Object {
        $_.Groups[1].Value.ToUpperInvariant()
    } | Sort-Object -Unique)
    if($dlls.Count -eq 0){throw 'WGC_ENGINE_IMPORT: no DLL observations for this client'}
    foreach($dll in $dlls){
        if($dll -notin @('KERNEL32.DLL','ADVAPI32.DLL','WS2_32.DLL','API-MS-WIN-CORE-SYNCH-L1-2-0.DLL')){
            throw "WGC_ENGINE_IMPORT: unexpected DLL $dll"
        }
    }
    $winsock=[regex]::Matches($Imports,'(?ims)^\s*WS2_32\.dll\s*\r?\n(.*?)(?=^\s*[a-z0-9_.-]+\.dll\s*$|^\s*Summary\s*$|\z)')
    if($Probe -eq 'engine_stack'){
        if($winsock.Count -ne 0 -or $Map -match '(?im)\bws2_32:WS2_32\.dll\s*$'){
            throw 'WGC_ENGINE_IMPORT: stack must not import or link Winsock helpers'
        }
    }else{
        if($winsock.Count -ne 1){throw 'WGC_ENGINE_IMPORT: expected one Winsock observation'}
        $body=$winsock[0].Groups[1].Value
        $helpers=@([regex]::Matches($body,'(?im)^[ \t]*[0-9a-f]+[ \t]+([a-z_][a-z0-9_@]*)[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
        $ordinals=@([regex]::Matches($body,'(?im)^[ \t]*Ordinal[ \t]+([0-9]+)[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
        if($helpers.Count+$ordinals.Count -ne 2 -or @($helpers|Where-Object {$_ -ceq 'inet_ntop'}).Count -ne 1 -or
            @($helpers|Where-Object {$_ -cnotin @('inet_ntop','ntohs')}).Count -ne 0 -or
            $ordinals.Count -ne [regex]::Matches($body,'(?i)\bOrdinal\b').Count){
            throw 'WGC_ENGINE_IMPORT: expected exactly inet_ntop and ntohs Winsock helpers'
        }
        if($ordinals.Count){
            if($ordinals.Count -ne 1 -or $ordinals[0] -cne '15' -or 'ntohs' -cin $helpers){
                throw 'WGC_ENGINE_IMPORT: unexpected Winsock ordinal'
            }
            # dumpbin displays this SDK's ntohs import by ordinal. Resolve it
            # against the native System32 DLL captured and hashed by the runner.
            $exports=@([regex]::Matches($WinsockExports,'(?im)^[ \t]*15[ \t]+[0-9a-f]+[ \t]+[0-9a-f]+[ \t]+([^\s]+)') | ForEach-Object {$_.Groups[1].Value})
            if($exports.Count -ne 1 -or $exports[0] -cne 'ntohs'){
                throw 'WGC_ENGINE_IMPORT: native Winsock export proof for ordinal 15 is missing or mismatched'
            }
        }elseif(@($helpers|Where-Object {$_ -ceq 'ntohs'}).Count -ne 1){
            throw 'WGC_ENGINE_IMPORT: missing ntohs helper'
        }
        $linked=@([regex]::Matches($Map,'(?im)^[ \t]*[0-9a-f]+:[0-9a-f]+[ \t]+(__imp_\w+)[ \t]+[^\r\n]*\bws2_32:WS2_32\.dll[ \t]*\r?$') | ForEach-Object {$_.Groups[1].Value})
        if(@(Compare-Object @('__imp_inet_ntop','__imp_ntohs') @($linked|Sort-Object)).Count -ne 0){
            throw 'WGC_ENGINE_IMPORT: Winsock link map does not prove the exact imported helpers'
        }
    }
    if(-not $Map -or $Map -match '(?i)wg_bind_(?:win|std)|wg_tun_(?:windows|linux|darwin|channel)|wg_rwcancel|wg_uapi|wintun|tap-windows|libssl|libcrypto'){
        throw 'WGC_ENGINE_MAP: missing map or excluded vendor implementation'
    }
    $required=if($Probe -eq 'engine_stack'){
        @(@('lwip_init','wgc_windows_lwip:init.c.obj'),@('probe_layout','layout.c.obj'))
    }else{
        @(@('probe_device_up','engine_bridge:bridge.c.obj'),@('wg_device_new','wgc_windows_engine:wg_device.c.obj'))
    }
    foreach($entry in $required){
        $pattern='(?im)^\s*[0-9a-f]+:[0-9a-f]+\s+'+[regex]::Escape($entry[0])+'\s+[^\r\n]*\b'+[regex]::Escape($entry[1])+'\s*$'
        if($Map -notmatch $pattern){throw "WGC_ENGINE_MAP: missing probe-specific entry $($entry[0]) from $($entry[1])"}
    }
    return $dlls
}
Export-ModuleMember -Function Test-WgcEngineSources,Test-WgcEngineCoff,Test-WgcEngineLibrary,Test-WgcEngineInspection
