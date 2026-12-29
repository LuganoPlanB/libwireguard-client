# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
Set-StrictMode -Version Latest
function Assert-ContractObserver([string]$Object) {
    $required=@();$forbidden=@();$label=''
    switch([IO.Path]::GetFileName($Object)) {
        'owner_injected.cpp.obj' {
            $label='owner'
            $upstream=@('lwip_init','sys_restart_timeouts','sys_check_timeouts','sys_timeouts_sleeptime','sys_timeout','sys_untimeout',
                'netif_add','netif_set_default','netif_set_up','netif_set_down','netif_set_link_up','netif_set_link_down','netif_remove',
                'ip4_route','ip4_output_if','pbuf_alloc','pbuf_take','pbuf_copy_partial','pbuf_free','ip_input')
            $required=@($upstream|ForEach-Object {"__wrap_wgc_private_$_"})
            $forbidden=@($upstream)+@($upstream|ForEach-Object {"wgc_private_$_"})
        }
        'packets_injected.c.obj' { $label='packets';$required=@('__wrap_calloc','__wrap_free');$forbidden=@('calloc','free') }
        'runtime_injected.cpp.obj' { $label='runtime';$required=@('contract_native_lock_before','contract_native_lock_after','contract_native_wait','contract_native_clock') }
        'tunnel_injected.cpp.obj' {
            $label='tunnel';$required=@('contract_teardown_start','contract_teardown_ready','contract_teardown_submit','contract_teardown_status',
                'contract_teardown_stop','contract_teardown_event','contract_teardown_wait','contract_teardown_signal','contract_teardown_clock')
        }
        'engine_injected.c.obj' { $label='engine';$required=@('contract_calloc','contract_engine_fault');$forbidden=@('calloc') }
        'config_backend.cpp.obj' { $label='config';$required=@('contract_sodium_memzero');$forbidden=@('sodium_memzero','wgc_private_sodium_memzero') }
        default { return }
    }
    $coff=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes($Object))
    $references=@($coff.Symbols|Where-Object {$_.External -and -not $_.Definition}|ForEach-Object {$_.Name})
    foreach($name in $required){if($name -cnotin $references){throw "Missing $label observer reference $name"}}
    foreach($name in $forbidden){if($name -cin $references){throw "Bypassed $label observer through $name"}}
    Write-Output "RESULT observer $label references=$($required.Count) bypasses=0"
}
