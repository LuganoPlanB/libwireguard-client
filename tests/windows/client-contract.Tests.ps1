# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$InputDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$checks=[Collections.Generic.List[object]]::new()
function Invoke-Check([string]$Label,[string]$Program,[string[]]$Arguments) {
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
$expected=@('client_header_c','client_header_cpp','windows-contract-documentation','windows-contract-config-validation','windows-contract-config-allocation',
    'windows-contract-config-guard','windows-contract-snapshot-ownership','windows-contract-snapshot-allocation','windows-contract-snapshot-replacement',
    'windows-contract-policy-decisions','windows-contract-policy-engine-allowedips','windows-contract-policy-ip-envelopes',
    'windows-contract-policy-related-errors','windows-contract-policy-flow-admission','windows-contract-policy-length-fuzz',
    'windows-contract-config-parity','windows-contract-owner-queues','windows-contract-owner-timers','windows-contract-owner-deadlines',
    'windows-contract-owner-faults','windows-contract-packets','windows-contract-boundary-entry','windows-contract-boundary-callback',
    'windows-contract-boundary-worker','windows-contract-boundary-guard','windows-contract-api-symbols')
$ownerCases=@('idle','routing','timers','producers','contention','restart','failure','bounds','fairness','clock-failure','admission','ordering','timer-bounds')
$packetCases=@('chains','queues','allocation','close','contention','batches')
$teardownCases=@('readiness','gate','gate-wait','gate-signal','gate-clock','delayed','stack','suspend','self','loss','late-loss','cleanup-pressure')
foreach($case in $ownerCases){$expected+="windows-contract-portable-owner-$case"}
foreach($case in $packetCases){$expected+="windows-contract-portable-packets-$case"}
foreach($mode in @('inline','workers')) {
    foreach($case in @('lifecycle','psk','progress','stale','cancel','wrong-key','silent','ownership','cycles','faults','c-faults')) {
        $expected+="windows-contract-$case-$mode"
    }
    foreach($case in $teardownCases){$expected+="windows-contract-teardown-$case-$mode"}
}
try {
    $controls=Invoke-Check observer-controls (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive',
        '-File',(Join-Path $PSScriptRoot 'observer-controls.Tests.ps1'),'-WorkDirectory',(Join-Path $WorkDirectory 'observer-controls'))
    if((Get-Content $controls -Raw) -notmatch 'RESULT observer-controls executed=16 passed=16 failed=0 skipped=0') {
        throw 'Missing observer positive/negative controls'
    }
    foreach($configuration in @('Debug','Release')) {
        $build=Join-Path $WorkDirectory $configuration
        $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',$root,'-B',$build,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=ON',"-DWGC_INPUT_DIR=$InputDirectory",
            "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $built=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
        $builtText=Get-Content $built -Raw
        foreach($observation in @('owner references=20','packets references=2','runtime references=4','tunnel references=9','engine references=2','config references=1')) {
            if($builtText -notmatch "RESULT observer $observation bypasses=0"){throw "Missing compiled observer coverage: $observation"}
        }
        $junit=Join-Path $WorkDirectory "ctest-$configuration.xml"
        $null=Invoke-Check "ctest-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure','--no-tests=error',
            '-R','^(windows-contract-|client_header_)','--output-junit',$junit)
        [xml]$result=Get-Content $junit -Raw
        $cases=@($result.testsuite.testcase)
        if($cases.Count -ne 91 -or @(Compare-Object ($expected|Sort-Object) ($cases.name|Sort-Object)).Count -ne 0 -or
            [int]$result.testsuite.failures -ne 0 -or [int]$result.testsuite.skipped -ne 0 -or [int]$result.testsuite.disabled -ne 0) {
            throw 'Expected all 91 named C/C++ API contract tests without skips'
        }
        $last=Get-Content (Join-Path $build 'Testing/Temporary/LastTest.log') -Raw
        foreach($case in $ownerCases){
            if($last -notmatch "RESULT portable-owner case=$case passed=1 failed=0 skipped=0 assertions=[1-9][0-9]*"){
                throw "Missing executed native owner case $case"
            }
        }
        foreach($case in $packetCases){
            if($last -notmatch "RESULT portable-packets case=$case passed=1 failed=0 skipped=0 assertions=[1-9][0-9]*"){
                throw "Missing executed native packet case $case"
            }
        }
        foreach($case in $teardownCases){
            if(([regex]::Matches($last,"RESULT teardown case=$case passed=1 failed=0 skipped=0")).Count -ne 2){
                throw "Missing both executed native teardown modes for $case"
            }
        }
        foreach($kind in @('stream','datagram')) {
            if(([regex]::Matches($last,"RESULT generation kind=$kind independent-peer=1 retained-handle=1 authenticated-udp=1")).Count -ne 2) {
                throw "Missing both independent replacement generation modes for $kind"
            }
        }
        if($last -notmatch 'RESULT boundary case=entry executed=18 passed=18 failed=0 skipped=0' -or
            $last -notmatch 'RESULT boundary case=callback executed=19 passed=19 failed=0 skipped=0' -or
            $last -notmatch 'RESULT boundary case=worker executed=19 passed=19 failed=0 skipped=0' -or
            $last -notmatch 'RESULT boundary case=guard executed=1 passed=1 failed=0 skipped=0' -or
            $last -notmatch 'RESULT public-api names=21 unique=21' -or
            $last -notmatch 'RESULT cancellation admitted-wait=1 settled=1' -or
            $last -notmatch 'RESULT lifecycle layout=7 null=4 ipv6-owner=1 cancellation-sticky=1' -or
            ([regex]::Matches($last,'RESULT progress requested-all=1 prefix-credit=1 bytes=20000 eof=1')).Count -ne 2 -or
            $last -notmatch 'RESULT c-faults executed=4 passed=4 failed=0 skipped=0') {throw 'Missing native boundary/API/cancellation/fault evidence'}
        $repeatJunit=Join-Path $WorkDirectory "progress-repeat-$configuration.xml"
        $repeat=Invoke-Check "progress-repeat-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure','--no-tests=error',
            '-R','^windows-contract-progress-(inline|workers)$','--repeat','until-fail:5','--output-junit',$repeatJunit)
        [xml]$repeated=Get-Content $repeatJunit -Raw
        if(@($repeated.testsuite.testcase).Count -ne 2 -or [int]$repeated.testsuite.failures -ne 0 -or [int]$repeated.testsuite.skipped -ne 0 -or
            ([regex]::Matches((Get-Content $repeat -Raw),'windows-contract-progress-(inline|workers)\s+\.+\s+Passed')).Count -ne 10) {
            throw 'Expected five successful same-binary progress repetitions in each mode'
        }
        $artifacts=@('wireguard-client.lib','client_header_c.exe','client_header_cpp.exe','contract_config_c.exe','contract_config_snapshot.exe',
            'contract_policy.exe','contract_envelopes.exe','contract_parity.exe','contract_owner.exe','contract_packets.exe',
            'contract_boundary.exe','contract_peer.exe','contract_lifecycle.exe','contract_lifecycle_faults.exe',
            'contract_owner_portable.exe','contract_packets_portable.exe','contract_lifecycle_teardown.exe')
        @($artifacts | ForEach-Object {
            $path=Join-Path $build $_
            [pscustomobject]@{path=$path;bytes=(Get-Item $path).Length;sha256=(Get-FileHash $path -Algorithm SHA256).Hash}
        }) | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory "artifacts-$configuration.json")
    }
    Write-Output 'RESULT configurations=2 executed=182 passed=182 failed=0 skipped=0 progress-repetitions=20'
} finally {
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
