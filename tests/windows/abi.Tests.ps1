# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

[CmdletBinding()]
param([Parameter(Mandatory)] [string] $WorkDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Inspection.psm1') -Force
$source = Join-Path $PSScriptRoot 'abi'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$publicHeader = Join-Path $root 'include/wireguard_client.h'
$checks = [Collections.Generic.List[object]]::new()
$binaries = [Collections.Generic.List[object]]::new()
$toolHashes = [Collections.Generic.List[object]]::new()
$testResults = [Collections.Generic.List[object]]::new()
$passed = 0
$failed = 0

function Invoke-ProbeCommand {
    param([string] $Label, [string] $Program, [string[]] $Arguments, [string] $Log)
    & $Program @Arguments > $Log 2>&1
    $code = $LASTEXITCODE
    $checks.Add([pscustomobject]@{
        label = $Label; program = $Program; arguments = $Arguments
        cwd = (Get-Location).Path; exit = $code
        observedAt = [DateTime]::UtcNow.ToString('o')
        log = $Log; sha256 = (Get-FileHash -LiteralPath $Log -Algorithm SHA256).Hash
    })
    return $code
}
function Assert-ProbeCommand {
    param([string] $Label, [string] $Program, [string[]] $Arguments, [string] $Log)
    if ((Invoke-ProbeCommand $Label $Program $Arguments $Log) -ne 0) {
        throw "Command failed: $Label; see $Log"
    }
}
function Test-NativeCase {
    param([string] $CaseName, [scriptblock] $Body)
    try { & $Body; $script:passed++; Write-Output "PASS $CaseName" }
    catch { $script:failed++; Write-Output "FAIL ${CaseName}: $($_.Exception.Message)" }
}

if (-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or
    (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute, new owned scratch directory; stale builds are rejected'
}
$environment = Initialize-WgcWindowsEnvironment
$null = New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $WorkDirectory 'environment.json')
foreach ($tool in $environment.tools.GetEnumerator()) {
    $toolHashes.Add([pscustomobject]@{ name = $tool.Key; path = $tool.Value
        sha256 = (Get-FileHash -LiteralPath $tool.Value -Algorithm SHA256).Hash })
}
$requiredSources = @('ci/windows.ps1', 'ci/windows/Environment.psm1', 'include/wireguard_client.h',
    'tests/windows/README.md', 'tests/windows/environment.Tests.ps1', 'tests/windows/Inspection.psm1',
    'tests/windows/inspection.Tests.ps1', 'tests/windows/abi.Tests.ps1', 'tests/windows/abi/CMakeLists.txt',
    'tests/windows/abi/contract.h', 'tests/windows/abi/client.h', 'tests/windows/abi/probe.cpp',
    'tests/windows/abi/consumer.c', 'tests/windows/abi/consumer.cpp')
$sourceHashes = @($requiredSources | Sort-Object | ForEach-Object {
    [pscustomobject]@{ path = $_; sha256 = (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash }
})
$headerHash = (Get-FileHash -LiteralPath $publicHeader -Algorithm SHA256).Hash
$initialLocation = Get-Location
try {
    Set-Location $WorkDirectory
    Test-NativeCase inspection-controls {
        $shell = (Get-Process -Id $PID).Path
        Assert-ProbeCommand inspection-controls $shell @('-NoLogo', '-NoProfile', '-NonInteractive', '-File',
            (Join-Path $PSScriptRoot 'inspection.Tests.ps1')) (Join-Path $WorkDirectory 'inspection-controls.log')
        if ((Get-Content -LiteralPath (Join-Path $WorkDirectory 'inspection-controls.log') -Raw) -notmatch
            'RESULT executed=19 passed=19 failed=0 skipped=0') { throw 'Expected all 19 inspection controls' }
    }
    foreach ($configuration in @('Debug', 'Release')) {
        $build = Join-Path $WorkDirectory $configuration
        Test-NativeCase "build-and-run-$configuration" {
            # Bypass launchers deliberately: this isolated compiler/ABI probe
            # must observe the selected real cl.exe and its direct diagnostics.
            Assert-ProbeCommand "configure-$configuration" $environment.tools.cmake @('-S', $source, '-B', $build,
                '-G', 'Ninja', "-DCMAKE_BUILD_TYPE=$configuration", '-DBUILD_TESTING=ON',
                '-DCMAKE_C_COMPILER_LAUNCHER=', '-DCMAKE_CXX_COMPILER_LAUNCHER=') (Join-Path $WorkDirectory "configure-$configuration.log")
            Assert-ProbeCommand "build-$configuration" $environment.tools.cmake @('--build', $build, '--verbose') (Join-Path $WorkDirectory "build-$configuration.log")
            $ctest = $environment.tools.ctest
            Assert-ProbeCommand "ctest-$configuration" $ctest @('--test-dir', $build, '--output-on-failure',
                '--no-tests=error', '--output-junit', (Join-Path $build 'ctest.xml')) (Join-Path $WorkDirectory "ctest-$configuration.log")
            [xml] $results = Get-Content -LiteralPath (Join-Path $build 'ctest.xml') -Raw
            $cases = @($results.testsuite.testcase)
            if ($cases.Count -ne 2 -or 'abi_c' -notin $cases.name -or 'abi_cpp' -notin $cases.name -or
                [int]$results.testsuite.failures -ne 0 -or [int]$results.testsuite.disabled -ne 0 -or
                [int]$results.testsuite.skipped -ne 0) {
                throw 'Expected both C17/C++20 runtime tests with no failures or skips'
            }
            $testResults.Add([pscustomobject]@{ configuration = $configuration; executed = 2
                passed = 2; failed = 0; skipped = 0; identities = @($cases.name)
                path = (Join-Path $build 'ctest.xml')
                sha256 = (Get-FileHash -LiteralPath (Join-Path $build 'ctest.xml') -Algorithm SHA256).Hash })
            $commands = @(Get-Content -LiteralPath (Join-Path $build 'compile_commands.json') -Raw | ConvertFrom-Json)
            Test-WgcAbiCommands $commands $configuration
        }
        Test-NativeCase "inspect-$configuration" {
            $artifacts = @(Get-Content -LiteralPath (Join-Path $build 'artifacts.txt'))
            if ($artifacts.Count -ne 3) { throw 'Expected library and both clients' }
            $library = $artifacts[0]
            $directives = Join-Path $build 'library-directives.log'
            Assert-ProbeCommand "directives-$configuration" $environment.tools.dumpbin @('/nologo', '/directives', $library) $directives
            $libraryHeaders = Join-Path $build 'library-headers.log'
            Assert-ProbeCommand "library-headers-$configuration" $environment.tools.dumpbin @('/nologo', '/headers', $library) $libraryHeaders
            $symbols = Join-Path $build 'library-symbols.log'
            Assert-ProbeCommand "symbols-$configuration" $environment.tools.dumpbin @('/nologo', '/symbols', $library) $symbols
            if ((Get-Content -LiteralPath $symbols -Raw) -notmatch '(?m)External\s+\|\s+wgc_abi_exchange\s*$') {
                throw 'Expected the undecorated C linkage probe symbol'
            }
            foreach ($artifact in $artifacts) {
                $binaries.Add([pscustomobject]@{ configuration = $configuration; path = $artifact
                    sha256 = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash })
            }
            foreach ($client in $artifacts[1..2]) {
                $name = [IO.Path]::GetFileNameWithoutExtension($client)
                $headers = Join-Path $build "$name-headers.log"
                $imports = Join-Path $build "$name-imports.log"
                Assert-ProbeCommand "headers-$configuration-$name" $environment.tools.dumpbin @('/nologo', '/headers', $client) $headers
                Assert-ProbeCommand "imports-$configuration-$name" $environment.tools.dumpbin @('/nologo', '/imports', $client) $imports
                $clientHeaderText = Get-Content -LiteralPath $headers -Raw
                $libraryHeaderText = Get-Content -LiteralPath $libraryHeaders -Raw
                $directiveText = Get-Content -LiteralPath $directives -Raw
                $importText = Get-Content -LiteralPath $imports -Raw
                $dlls = @(Test-WgcAbiInspection $libraryHeaderText $clientHeaderText $directiveText $importText $configuration)
                Write-Output "IMPORTS $configuration $name $($dlls -join ',')"
            }
        }
    }
    foreach ($control in @('x86', 'packed', 'dynamic-crt')) {
        Test-NativeCase "reject-$control" {
            $compiler = $environment.tools.cl
            $arguments = @('/nologo', '/std:c17', '/c', '/DWGC_ABI_DEBUG=0', '/I', (Join-Path $root 'include'))
            $diagnostic = 'WGC_ABI_LAYOUT'
            if ($control -eq 'x86') {
                $compiler = Join-Path (Split-Path (Split-Path $compiler)) 'x86/cl.exe'
                if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Actual Hostx64/x86 compiler missing; x86 control unverified' }
                $toolHashes.Add([pscustomobject]@{ name = 'x86-cl'; path = $compiler
                    sha256 = (Get-FileHash -LiteralPath $compiler -Algorithm SHA256).Hash })
                $arguments += '/MT'; $diagnostic = 'WGC_ABI_TARGET'
            } elseif ($control -eq 'packed') {
                $arguments += @('/MT', '/Zp1')
            } else {
                $arguments += '/MD'; $diagnostic = 'WGC_ABI_CRT'
            }
            $object = Join-Path $WorkDirectory "$control.obj"
            $arguments += @("/Fo$object", (Join-Path $source 'consumer.c'))
            $log = Join-Path $WorkDirectory "$control.log"
            $code = Invoke-ProbeCommand "reject-$control" $compiler $arguments $log
            if ($code -eq 0 -or (Test-Path -LiteralPath $object) -or
                (Get-Content -LiteralPath $log -Raw) -notmatch $diagnostic) {
                throw "Expected compile rejection $diagnostic without an object; see $log"
            }
        }
    }
    Test-NativeCase public-header-unchanged {
        if ((Get-FileHash -LiteralPath $publicHeader -Algorithm SHA256).Hash -cne $headerHash) {
            throw 'The public header changed during the probe'
        }
    }
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{ checks = @($checks.ToArray()); binaries = @($binaries.ToArray())
        sources = $sourceHashes; tools = @($toolHashes.ToArray()); testResults = @($testResults.ToArray())
        publicHeader = $publicHeader; publicHeaderSha256 = $headerHash
        passed = $passed; failed = $failed; skipped = 0; host = $environment.host } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed + $failed) passed=$passed failed=$failed skipped=0"
if ($failed) { exit 1 }
