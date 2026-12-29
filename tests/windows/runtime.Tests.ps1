# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $WorkDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Inspection.psm1') -Force
if (-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$checks=[Collections.Generic.List[object]]::new()
$binaries=[Collections.Generic.List[object]]::new()
$results=[Collections.Generic.List[object]]::new()
$requiredSources=@('ci/windows/Environment.psm1','src/internal/runtime.hpp','src/internal/types.hpp',
    'src/platform/windows/native.hpp','src/platform/windows/runtime.cpp','tests/windows/Inspection.psm1',
    'tests/windows/runtime.Tests.ps1','tests/windows/runtime/CMakeLists.txt','tests/windows/runtime/client.cpp',
    'tests/windows/runtime/faults.hpp','tests/windows/runtime/faults.cpp','tests/windows/runtime/control.cpp',
    'tests/platform/shared_contract.cpp','tests/platform/contract_cases.hpp')
$sourceHashes=@($requiredSources|Sort-Object|ForEach-Object {
    [pscustomobject]@{path=$_;sha256=(Get-FileHash (Join-Path $root $_) -Algorithm SHA256).Hash}
})
$expected=@('runtime_conversion','runtime_clocks','runtime_rounding','runtime_threads','runtime_exceptions',
    'runtime_self_join','runtime_mutexes','runtime_teardown','runtime_clock_faults','runtime_allocation_faults','runtime_thread_faults',
    'runtime_event_lifetime','runtime_event_deadlines','runtime_event_faults',
    'runtime_shared_clock-owner','runtime_shared_thread-join','runtime_shared_scoped-lock',
    'runtime_shared_wake-before-wait','runtime_shared_cancel-before-wait',
    'runtime_cancel_during','runtime_signal_during','runtime_multiple_waits','runtime_readiness_race',
    'runtime_race_cleanup','runtime_spurious_wakes','runtime_wake_storm','runtime_shutdown_cycles')
$passed=0; $failed=0
function Invoke-Check {
    param([string] $Label,[string] $Program,[string[]] $Arguments)
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
$initialLocation=Get-Location
try {
    Set-Location $WorkDirectory
    foreach($configuration in @('Debug','Release')) {
        try {
            $build=Join-Path $WorkDirectory $configuration
            $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'runtime'),
                '-B',$build,'-G','Ninja',"-DCMAKE_BUILD_TYPE=$configuration",
                "-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
            $commands=@(Get-Content (Join-Path $build 'compile_commands.json') -Raw|ConvertFrom-Json)
            if($commands.Count -ne 9){throw 'Expected normal/injected runtime, shared contracts and test units'}
            $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
            foreach($command in $commands) {
                $flags=@([regex]::Matches($command.command,'(?:^|\s)[/-](M[DT]d?)(?=\s|$)'))
                if($flags.Count -ne 1 -or $flags[0].Groups[1].Value -cne $crt -or
                    $command.command -notmatch '[/-]std:c\+\+20(?:\s|$)'){throw 'Wrong language or static CRT'}
            }
            $junitPath=Join-Path $WorkDirectory "ctest-$configuration.xml"
            $null=Invoke-Check "ctest-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure',
                '--no-tests=error','--output-junit',$junitPath)
            [xml]$junit=Get-Content $junitPath -Raw
            $cases=@($junit.testsuite.testcase)
            if($cases.Count -ne $expected.Count -or
               @(Compare-Object ($expected|Sort-Object) ($cases.name|Sort-Object)).Count -ne 0 -or
               [int]$junit.testsuite.failures -ne 0 -or [int]$junit.testsuite.skipped -ne 0 -or
               [int]$junit.testsuite.disabled -ne 0){throw 'Expected every named runtime case without skips'}
            $results.Add([pscustomobject]@{configuration=$configuration;executed=$cases.Count;passed=$cases.Count;failed=0;skipped=0
                identities=@($cases.name);path=$junitPath;sha256=(Get-FileHash $junitPath -Algorithm SHA256).Hash})
            $paths=@(Get-Content (Join-Path $build 'artifacts.txt'))
            if($paths.Count -ne 5){throw 'Expected two libraries and three clients'}
            foreach($path in $paths) {
                $binaries.Add([pscustomobject]@{configuration=$configuration;path=$path
                    sha256=(Get-FileHash $path -Algorithm SHA256).Hash;bytes=(Get-Item $path).Length})
            }
            for($i=0;$i -lt 3;$i++) {
                $library=if($i -eq 0){0}else{1}
                $headers=Invoke-Check "library-$i-headers-$configuration" $environment.tools.dumpbin @('/nologo','/headers',$paths[$library])
                $directives=Invoke-Check "library-$i-directives-$configuration" $environment.tools.dumpbin @('/nologo','/directives',$paths[$library])
                $clientHeaders=Invoke-Check "client-$i-headers-$configuration" $environment.tools.dumpbin @('/nologo','/headers',$paths[$i+2])
                $imports=Invoke-Check "client-$i-imports-$configuration" $environment.tools.dumpbin @('/nologo','/imports',$paths[$i+2])
                $null=Test-WgcAbiInspection (Get-Content $headers -Raw) (Get-Content $clientHeaders -Raw) `
                    (Get-Content $directives -Raw) (Get-Content $imports -Raw) $configuration
            }
            $passed++; Write-Output "PASS runtime-$configuration"
        } catch { $failed++; Write-Output "FAIL runtime-${configuration}: $($_.Exception.Message)" }
    }
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{checks=@($checks.ToArray());binaries=@($binaries.ToArray());testResults=@($results.ToArray())
        sources=$sourceHashes;host=$environment.host;passed=$passed;failed=$failed;skipped=0} |
        ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
