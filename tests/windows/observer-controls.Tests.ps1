# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if(Test-Path $WorkDirectory){throw 'Controls require new owned scratch'}
$null=New-Item -ItemType Directory -Path $WorkDirectory
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffNamespace.cs')
. (Join-Path $PSScriptRoot 'contract/Observers.ps1')
Add-Type @'
using System;
using System.Text;
public static class WgcObserverFixture {
    public static byte[] Object(string[] names) {
        string strings=String.Join("\0",names)+"\0";
        int table=60+18*names.Length;
        byte[] bytes=new byte[table+4+strings.Length];
        BitConverter.GetBytes((ushort)0x8664).CopyTo(bytes,0);
        BitConverter.GetBytes((ushort)1).CopyTo(bytes,2);
        BitConverter.GetBytes((uint)60).CopyTo(bytes,8);
        BitConverter.GetBytes((uint)names.Length).CopyTo(bytes,12);
        Encoding.ASCII.GetBytes(".text").CopyTo(bytes,20);
        BitConverter.GetBytes((uint)0x60500020).CopyTo(bytes,56);
        int offset=4;
        for(int i=0;i<names.Length;i++) {
            BitConverter.GetBytes((uint)offset).CopyTo(bytes,60+18*i+4);
            bytes[60+18*i+16]=2;
            offset+=names[i].Length+1;
        }
        BitConverter.GetBytes((uint)(strings.Length+4)).CopyTo(bytes,table);
        Encoding.ASCII.GetBytes(strings).CopyTo(bytes,table+4);
        return bytes;
    }
}
'@
$owner=@('lwip_init','sys_restart_timeouts','sys_check_timeouts','sys_timeouts_sleeptime','sys_timeout','sys_untimeout',
    'netif_add','netif_set_default','netif_set_up','netif_set_down','netif_set_link_up','netif_set_link_down','netif_remove',
    'ip4_route','ip4_output_if','pbuf_alloc','pbuf_take','pbuf_copy_partial','pbuf_free','ip_input')
$specs=@(
    @{file='owner_injected.cpp.obj';refs=@($owner|ForEach-Object {"__wrap_wgc_private_$_"})},
    @{file='packets_injected.c.obj';refs=@('__wrap_calloc','__wrap_free')},
    @{file='runtime_injected.cpp.obj';refs=@('contract_native_lock_before','contract_native_lock_after','contract_native_wait','contract_native_clock')},
    @{file='tunnel_injected.cpp.obj';refs=@('contract_teardown_start','contract_teardown_ready','contract_teardown_submit','contract_teardown_status',
        'contract_teardown_stop','contract_teardown_event','contract_teardown_wait','contract_teardown_signal','contract_teardown_clock')},
    @{file='engine_injected.c.obj';refs=@('contract_calloc','contract_engine_fault')},
    @{file='config_backend.cpp.obj';refs=@('contract_sodium_memzero')}
)
$count=0
function Check([string]$File,[string[]]$References,[string]$Failure='') {
    $script:count++
    $directory=Join-Path $WorkDirectory "$script:count"
    $null=New-Item -ItemType Directory -Path $directory
    $path=Join-Path $directory $File
    [IO.File]::WriteAllBytes($path,[WgcObserverFixture]::Object($References))
    $rejected=$false
    try { Assert-ContractObserver $path } catch {
        if(-not $Failure -or $_.Exception.Message -notmatch $Failure){throw}
        $rejected=$true
    }
    if($Failure -and -not $rejected){throw 'Invalid observer object accepted'}
}
foreach($spec in $specs) {
    Check $spec.file $spec.refs
    Check $spec.file @('unrelated_reference') 'Missing .* observer reference'
}
Check $specs[0].file (@($specs[0].refs)+@('pbuf_alloc')) 'Bypassed owner observer'
Check $specs[0].file (@($specs[0].refs)+@('wgc_private_ip_input')) 'Bypassed owner observer'
Check $specs[1].file (@($specs[1].refs)+@('calloc')) 'Bypassed packets observer'
Check $specs[5].file (@($specs[5].refs)+@('sodium_memzero')) 'Bypassed config observer'
if($count -ne 16){throw 'Missing observer controls'}
Write-Output 'RESULT observer-controls executed=16 passed=16 failed=0 skipped=0'
