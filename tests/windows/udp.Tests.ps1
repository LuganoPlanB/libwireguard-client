# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $WorkDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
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
    'src/platform/windows/native.hpp','src/platform/windows/runtime.cpp','src/platform/windows/udp.cpp',
    'tests/windows/udp.Tests.ps1','tests/windows/udp/CMakeLists.txt','tests/windows/udp/client.cpp',
    'tests/windows/udp/faults.hpp','tests/windows/udp/faults.cpp','tests/windows/udp/control.cpp')
$sourceHashes=@($requiredSources|Sort-Object|ForEach-Object {
    $path=Join-Path $root $_
    [pscustomobject]@{path=$_;bytes=(Get-Item $path).Length;sha256=(Get-FileHash $path -Algorithm SHA256).Hash}
})
$expected=@('udp_ipv4','udp_ipv6','udp_arguments','udp_ownership','udp_cycles',
    'udp_startup_faults','udp_acquisition_faults','udp_send_faults','udp_peer_filter',
    'udp_receive_ipv4','udp_receive_ipv6','udp_receive_frames','udp_receive_arguments','udp_receive_deadlines',
    'udp_icmp_error','udp_receive_faults','udp_cancel_during','udp_control_clock_faults','udp_readiness_race','udp_race_cleanup',
    'udp_cancel_after_receive','udp_deadline_readiness','udp_spurious_wakes','udp_buffer_lifetime','udp_reuse_stress')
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
            $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'udp'),
                '-B',$build,'-G','Ninja',"-DCMAKE_BUILD_TYPE=$configuration","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
            $commands=@(Get-Content (Join-Path $build 'compile_commands.json') -Raw|ConvertFrom-Json)
            if($commands.Count -ne 9){throw 'Expected normal/injected UDP/runtime and five test units'}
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
               [int]$junit.testsuite.disabled -ne 0){throw 'Expected every named UDP case without skips'}
            $results.Add([pscustomobject]@{configuration=$configuration;executed=$cases.Count;passed=$cases.Count;failed=0;skipped=0
                identities=@($cases.name);path=$junitPath;sha256=(Get-FileHash $junitPath -Algorithm SHA256).Hash})
            $paths=@(Get-Content (Join-Path $build 'artifacts.txt'))
            if($paths.Count -ne 5){throw 'Expected two libraries and three clients'}
            foreach($path in $paths) {
                $binaries.Add([pscustomobject]@{configuration=$configuration;path=$path
                    sha256=(Get-FileHash $path -Algorithm SHA256).Hash;bytes=(Get-Item $path).Length})
                $headers=Invoke-Check "headers-$($binaries.Count)-$configuration" $environment.tools.dumpbin @('/nologo','/headers',$path)
                $machines=@([regex]::Matches((Get-Content $headers -Raw),'(?im)^\s*([0-9a-f]+) machine \([^\r\n]+\)\s*$'))
                if($machines.Count -eq 0 -or @($machines|Where-Object {$_.Groups[1].Value -ine '8664'}).Count){throw 'Expected only x64 COFF'}
                if($path.EndsWith('.lib')) {
                    $directives=Invoke-Check "directives-$($binaries.Count)-$configuration" $environment.tools.dumpbin @('/nologo','/directives',$path)
                    $text=Get-Content $directives -Raw
                    $runtime=if($configuration -eq 'Debug'){'MTd_StaticDebug'}else{'MT_StaticRelease'}
                    if($text -notmatch [regex]::Escape("RuntimeLibrary=$runtime")){throw 'Missing static CRT directive'}
                    $suffix=if($configuration -eq 'Debug'){'d'}else{''}
                    $libraries=@([regex]::Matches($text,'(?i)[/-]DEFAULTLIB:(?:"([^"]+)"|([^\s]+))')|ForEach-Object {
                        ($_.Groups[1].Value+$_.Groups[2].Value).ToLowerInvariant() -replace '\.lib$',''
                    })
                    foreach($required in @("libcmt$suffix","libcpmt$suffix")) {
                        if($required -notin $libraries){throw "Missing static runtime library $required"}
                    }
                    # The SDK's IPv6 declarations also request the system UUID library.
                    foreach($library in $libraries) {
                        if($library -notin @("libcmt$suffix","libcpmt$suffix","libvcruntime$suffix","libucrt$suffix",'oldnames','uuid')) {
                            throw "Unexpected default library $library"
                        }
                    }
                } else {
                    $imports=Invoke-Check "imports-$($binaries.Count)-$configuration" $environment.tools.dumpbin @('/nologo','/imports',$path)
                    $dlls=@([regex]::Matches((Get-Content $imports -Raw),'(?im)^\s*([a-z0-9_.-]+\.dll)\s*$')|
                        ForEach-Object {$_.Groups[1].Value.ToUpperInvariant()}|Sort-Object -Unique)
                    if('WS2_32.DLL' -notin $dlls -or 'KERNEL32.DLL' -notin $dlls){throw 'Missing expected system imports'}
                    foreach($dll in $dlls){if($dll -notin @('KERNEL32.DLL','WS2_32.DLL')){throw "Unexpected DLL $dll"}}
                }
            }
            $passed++; Write-Output "PASS udp-$configuration"
        } catch { $failed++; Write-Output "FAIL udp-${configuration}: $($_.Exception.Message)" }
    }
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{checks=@($checks.ToArray());binaries=@($binaries.ToArray());testResults=@($results.ToArray())
        sources=$sourceHashes;host=$environment.host;passed=$passed;failed=$failed;skipped=0} |
        ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
