# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $WorkDirectory,
      [Parameter(Mandatory)][string] $InputDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$checks=[Collections.Generic.List[object]]::new()
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
function Invoke-Check([string] $Label,[string] $Program,[string[]] $Arguments,[string] $Failure='') {
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($Failure) {
        if($code -eq 0 -or (Get-Content $log -Raw) -notmatch $Failure){throw "Control failed: $Label; see $log"}
    } elseif($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
try {
    $commandControls=Invoke-Check command-controls (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive',
        '-File',(Join-Path $PSScriptRoot 'command-controls.Tests.ps1'),'-WorkDirectory',(Join-Path $WorkDirectory 'command-controls'),
        '-Cmake',$environment.tools.cmake)
    if((Get-Content $commandControls -Raw) -notmatch 'RESULT executed=42 passed=42 failed=0 skipped=0') {
        throw 'Expected all 42 compile command controls'
    }
    foreach($configuration in @('Debug','Release')) {
        foreach($testing in @('ON','OFF')) {
            $label="$configuration-$testing"
            $build=Join-Path $WorkDirectory $label
            $null=Invoke-Check "configure-$label" $environment.tools.cmake @('-S',$root,'-B',$build,'-G','Ninja',
                "-DCMAKE_BUILD_TYPE=$configuration","-DBUILD_TESTING=$testing","-DWGC_INPUT_DIR=$InputDirectory",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $buildLog=Invoke-Check "build-$label" $environment.tools.cmake @('--build',$build,'--verbose')
            if((Get-Content $buildLog -Raw) -notmatch 'build commands retain explicit C17/C\+\+20') {
                throw 'Missing production compile settings gate'
            }
            $library=Join-Path $build 'wireguard-client.lib'
            if(-not (Test-Path $library -PathType Leaf)){throw 'Missing production wireguard-client.lib'}
            $null=Invoke-Check "symbols-$label" $environment.tools.dumpbin @('/nologo','/symbols',$library)
            $null=Invoke-Check "directives-$label" $environment.tools.dumpbin @('/nologo','/directives',$library)
            $namespaceLog=Invoke-Check "namespace-controls-$label" (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive',
                '-File',(Join-Path $PSScriptRoot 'client-namespace.Tests.ps1'),'-WorkDirectory',(Join-Path $WorkDirectory "namespace-$label"),
                '-Clock',(Join-Path $build 'CMakeFiles/wgc_lwip_clock.dir/src/internal/lwip_clock.cpp.obj'),
                '-Consumer',(Join-Path $build 'wgc_client_objects.lib'))
            if((Get-Content $namespaceLog -Raw) -notmatch 'RESULT executed=29 passed=29 failed=0 skipped=0') {
                throw 'Expected all 29 synthetic/native STL namespace controls'
            }
            # Both dependency bytes and the transformation program are inputs to
            # the final archive rule, independently of first-party compilation.
            $vendors=@(Get-Content (Join-Path $build 'client-vendors.json') -Raw | ConvertFrom-Json)
            foreach($dependency in @($vendors[0],(Join-Path $root 'cmake/windows/Assemble-Coff.ps1'))) {
                $originalTime=[IO.File]::GetLastWriteTimeUtc($dependency)
                try {
                    [IO.File]::SetLastWriteTimeUtc($dependency,[DateTime]::UtcNow)
                    $kind=if($dependency -eq $vendors[0]){'vendor'}else{'script'}
                    $rebuilt=Invoke-Check "rebuild-$kind-$label" $environment.tools.cmake @('--build',$build,'--verbose')
                    if((Get-Content $rebuilt -Raw) -notmatch 'COFF client clock-definitions=1') {
                        throw "Final archive did not reassemble after $kind input update"
                    }
                } finally {[IO.File]::SetLastWriteTimeUtc($dependency,$originalTime)}
            }
            $commands=@(Get-Content (Join-Path $build 'compile_commands.json') -Raw | ConvertFrom-Json)
            foreach($command in $commands) {
                $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
                $flags=@([regex]::Matches($command.command,'(?:^|\s)[/-](M[DT]d?)(?=\s|$)'))
                if($flags.Count -ne 1 -or $flags[0].Groups[1].Value -cne $crt){throw "Wrong CRT: $($command.file)"}
                if($command.file -match 'fake_runtime|/platform/linux/'){throw 'Wrong production backend compiled'}
            }
            if($testing -eq 'ON') {
                $junit=Join-Path $WorkDirectory "ctest-$label.xml"
                $null=Invoke-Check "ctest-$label" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure',
                    '--no-tests=error','--output-junit',$junit)
                [xml]$result=Get-Content $junit -Raw
                $cases=@($result.testsuite.testcase)
                foreach($name in @('client_header_c','client_header_cpp','static-core-sources','static-core-commands')) {
                    if($name -cnotin $cases.name){throw "Missing intended test $name"}
                }
                foreach($case in @('idle','routing','timers','producers','contention','restart','failure','bounds','fairness','clock-failure','admission','ordering','timer-bounds')) {
                    if("windows-contract-portable-owner-$case" -cnotin $cases.name){throw "Missing native owner case $case"}
                }
                foreach($case in @('chains','queues','allocation','close','contention','batches')) {
                    if("windows-contract-portable-packets-$case" -cnotin $cases.name){throw "Missing native packet case $case"}
                }
                foreach($case in @('readiness','gate','gate-wait','gate-signal','gate-clock','delayed','stack','suspend','self','loss','late-loss','cleanup-pressure')) {
                    foreach($mode in @('inline','workers')) {
                        if("windows-contract-teardown-$case-$mode" -cnotin $cases.name){throw "Missing native teardown case $case/$mode"}
                    }
                }
                if($cases.Count -lt 20 -or [int]$result.testsuite.failures -ne 0 -or
                    [int]$result.testsuite.skipped -ne 0 -or [int]$result.testsuite.disabled -ne 0){throw 'Missing or failed production boundary tests'}
            }
            Get-FileHash $library -Algorithm SHA256 | ConvertTo-Json | Set-Content (Join-Path $WorkDirectory "artifact-$label.json")
        }
    }
    foreach($language in @('C','CXX')) {foreach($configuration in @('Debug','Release')) {foreach($placement in @('global','configuration')) {
        $flag="-DCMAKE_${language}_FLAGS"
        if($placement -eq 'configuration'){$flag+="_$($configuration.ToUpperInvariant())"}
        $flag+='=/Zp1'
        $label="packed-$language-$configuration-$placement"
        $null=Invoke-Check $label $environment.tools.cmake @('-S',$root,'-B',(Join-Path $WorkDirectory $label),'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",$flag) 'Unsupported compiled target ABI'
    }}}
    $null=Invoke-Check dynamic-crt $environment.tools.cmake @('-S',$root,'-B',(Join-Path $WorkDirectory 'dynamic'),'-G','Ninja',
        '-DCMAKE_BUILD_TYPE=Release','-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",'-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL') 'WGC_SODIUM_CRT'
    $fixture=Join-Path $WorkDirectory 'fixtures'
    $null=New-Item -ItemType Directory -Path $fixture
    'int example() { return 0; }' | Set-Content (Join-Path $fixture 'dummy.cpp')
    @'
cmake_minimum_required(VERSION 3.20)
project(wgc_client_boundary_control LANGUAGES C CXX)
include("${WGC_ROOT}/cmake/Portability.cmake")
set(BUILD_TESTING ON)
if(CASE STREQUAL "include")
  file(WRITE "${CMAKE_CURRENT_SOURCE_DIR}/dummy.cpp" "#include <windows.h>\nint example() { return 0; }\n")
endif()
wgc_common_objects(common dummy.cpp)
add_library(client STATIC $<TARGET_OBJECTS:common>)
if(CASE STREQUAL "fake")
  wgc_test_backend(fake dummy.cpp)
  target_link_libraries(client PRIVATE fake)
elseif(NOT CASE STREQUAL "missing")
  wgc_platform_objects(native dummy.cpp)
  target_link_libraries(client PRIVATE native)
endif()
if(CASE STREQUAL "mixed")
  wgc_platform_objects(second dummy.cpp)
  target_link_libraries(client PRIVATE second)
elseif(CASE STREQUAL "leaked")
  target_compile_definitions(common INTERFACE WGC_NATIVE_BACKEND_WINDOWS=1)
elseif(CASE STREQUAL "unregistered")
  file(WRITE "${CMAKE_CURRENT_SOURCE_DIR}/unregistered.hpp" "// deliberately unregistered\n")
endif()
wgc_require_production_backend(client)
wgc_add_boundary_checks(control ROOTS "${CMAKE_CURRENT_SOURCE_DIR}")
'@ | Set-Content (Join-Path $fixture 'CMakeLists.txt')
    foreach($case in @('missing','fake','mixed','leaked','unregistered','include')) {
        $diagnostic=switch($case) {
            missing {'WGC_BACKEND requires exactly one'}
            fake {'WGC_BACKEND test backend'}
            mixed {'WGC_BACKEND requires exactly one'}
            leaked {'Private compile settings leaked'}
            unregistered {'Unregistered source'}
            include {'Native include in portable code'}
        }
        $null=Invoke-Check "control-$case" $environment.tools.cmake @('-S',$fixture,'-B',(Join-Path $WorkDirectory "control-$case"),
            '-G','Ninja','-DCMAKE_BUILD_TYPE=Debug',"-DWGC_ROOT=$root","-DCASE=$case") $diagnostic
        Remove-Item (Join-Path $fixture 'unregistered.hpp') -Force -ErrorAction SilentlyContinue
    }
    'extern void getaddrinfo(void); void forbidden(void) { getaddrinfo(); }' | Set-Content (Join-Path $fixture 'resolver.c')
    $resolverObject=Join-Path $fixture 'resolver.obj'
    $null=Invoke-Check resolver-compile $environment.tools.cl @('/nologo','/c','/std:c17',"/Fo$resolverObject",(Join-Path $fixture 'resolver.c'))
    $null=Invoke-Check resolver-import $environment.tools.cmake @('-DWGC_COFF=ON',"-DNM=$($environment.tools.dumpbin)",
        "-DOBJECTS=$resolverObject",'-P',(Join-Path $root 'cmake/checks/CheckImports.cmake')) 'Forbidden native/network import'
    # Contaminate a complete delivered archive, so this also proves the check
    # examines backend members rather than just the portable object list.
    $contaminated=Join-Path $fixture 'backend-resolver.lib'
    $null=Invoke-Check resolver-archive $environment.tools.lib @('/nologo',"/out:$contaminated",$library,$resolverObject)
    $null=Invoke-Check resolver-archive-check $environment.tools.cmake @('-DWGC_COFF=ON',"-DNM=$($environment.tools.dumpbin)",
        "-DAR=$($environment.tools.lib)","-DARCHIVE=$contaminated",'-P',(Join-Path $root 'cmake/checks/CheckProductionArchive.cmake')) 'Forbidden host resolver'
    foreach($hook in @('faults','private-hook','native-hook','teardown-hook','owner-wrapper')) {
        $source=switch($hook) {
            faults {'namespace faults { void probe() {} }'}
            private-hook {'extern "C" void wgc_windows_test_probe() {}'}
            native-hook {'extern "C" void contract_native_probe() {}'}
            teardown-hook {'extern "C" void contract_teardown_probe() {}'}
            owner-wrapper {'extern "C" void __wrap_wgc_private_probe() {}'}
        }
        $hookSource=Join-Path $fixture "$hook.cpp"
        $hookObject=Join-Path $fixture "$hook.obj"
        $source | Set-Content $hookSource
        $null=Invoke-Check "$hook-compile" $environment.tools.cl @('/nologo','/c','/std:c++20',"/Fo$hookObject",$hookSource)
        $contaminated=Join-Path $fixture "$hook.lib"
        $null=Invoke-Check "$hook-archive" $environment.tools.lib @('/nologo',"/out:$contaminated",$library,$hookObject)
        $null=Invoke-Check "$hook-archive-check" $environment.tools.cmake @('-DWGC_COFF=ON',"-DNM=$($environment.tools.dumpbin)",
            "-DAR=$($environment.tools.lib)","-DARCHIVE=$contaminated",'-P',(Join-Path $root 'cmake/checks/CheckProductionArchive.cmake')) 'Forbidden test artifact'
    }
    Write-Output 'RESULT configurations=4 failed=0 skipped=0 controls=22 archive-rebuilds=8'
} finally {
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
