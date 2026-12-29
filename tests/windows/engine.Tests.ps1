# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $WorkDirectory,
      [Parameter(Mandatory)] [string] $InputDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'EngineInspection.psm1') -Force
$source=Join-Path $PSScriptRoot 'engine'
$checks=[Collections.Generic.List[object]]::new()
$artifacts=[Collections.Generic.List[object]]::new()
$results=[Collections.Generic.List[object]]::new()
$systemWinsock=$null
$passed=0; $failed=0
if (-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$InputDirectory=[IO.Path]::GetFullPath($InputDirectory)
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
function Invoke-Check {
    param([string] $Label, [string] $Program, [string[]] $Arguments)
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
function Test-Case {
    param([string] $Name,[scriptblock] $Body)
    try { & $Body; $script:passed++; Write-Output "PASS $Name" }
    catch { $script:failed++; Write-Output "FAIL ${Name}: $($_.Exception.Message)" }
}
$initialLocation=Get-Location
try {
    Set-Location $WorkDirectory
    # Resolve the selected host's ordinal imports against its protected native
    # System32 DLL, not a supplied DLL or PATH search. Preserve both identities.
    $systemDll=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WS2_32.dll'
    $systemHash=(Get-FileHash -LiteralPath $systemDll -Algorithm SHA256).Hash
    $exportLog=Invoke-Check winsock-system-exports $environment.tools.dumpbin @('/nologo','/exports',$systemDll)
    if((Get-FileHash -LiteralPath $systemDll -Algorithm SHA256).Hash -cne $systemHash){throw 'System Winsock DLL changed during export capture'}
    $systemWinsock=[pscustomobject]@{path=$systemDll;sha256=$systemHash;bytes=(Get-Item $systemDll).Length
        exports=$exportLog;exportsSha256=(Get-FileHash $exportLog -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')}
    $winsockExports=Get-Content $exportLog -Raw
    Test-Case inspection-controls {
        $shell=(Get-Process -Id $PID).Path
        $log=Invoke-Check inspection-controls $shell @('-NoLogo','-NoProfile','-NonInteractive','-File',
            (Join-Path $PSScriptRoot 'engine-inspection.Tests.ps1'))
        if((Get-Content $log -Raw) -notmatch 'RESULT executed=37 passed=37 failed=0 skipped=0') {
            throw 'Expected all 37 inspection controls'
        }
    }
    foreach($configuration in @('Debug','Release')) {
        Test-Case "engine-$configuration" {
            $build=Join-Path $WorkDirectory $configuration
            $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',$source,'-B',$build,'-G','Ninja',
                "-DCMAKE_BUILD_TYPE=$configuration","-DWGC_INPUT_DIR=$InputDirectory",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
            $commands=@(Get-Content (Join-Path $build 'compile_commands.json') -Raw | ConvertFrom-Json)
            Test-WgcEngineSources $commands @(Get-Content (Join-Path $build 'sources.txt')) $configuration
            $paths=@(Get-Content (Join-Path $build 'artifacts.txt'))
            if($paths.Count -ne 7){throw 'Expected four private archives and three clients'}
            $binarySet=@($paths | ForEach-Object {
                [pscustomobject]@{configuration=$configuration;path=$_;sha256=(Get-FileHash $_ -Algorithm SHA256).Hash;bytes=(Get-Item $_).Length}
            })
            foreach($entry in $binarySet){$artifacts.Add($entry)}
            $junitPath=Join-Path $WorkDirectory "ctest-$configuration.xml"
            $null=Invoke-Check "ctest-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure',
                '--no-tests=error','--output-junit',$junitPath)
            [xml]$junit=Get-Content $junitPath -Raw
            $cases=@($junit.testsuite.testcase)
            $expected=@('engine_c_inline','engine_c_workers','engine_cpp_inline','engine_cpp_workers','engine_stack','engine_teardown_patch')
            if($cases.Count -ne 6 -or @(Compare-Object ($expected|Sort-Object) ($cases.name|Sort-Object)).Count -ne 0 -or
                [int]$junit.testsuite.failures -ne 0 -or [int]$junit.testsuite.skipped -ne 0 -or [int]$junit.testsuite.disabled -ne 0){
                throw 'Expected six named engine/stack/patch tests with no skips'
            }
            $results.Add([pscustomobject]@{configuration=$configuration;executed=6;passed=6;failed=0;skipped=0
                identities=$cases.name;observedAt=[DateTime]::UtcNow.ToString('o');artifacts=$binarySet
                junit=$junitPath;junitSha256=(Get-FileHash $junitPath -Algorithm SHA256).Hash})
            foreach($library in $paths[0..3]) {
                $name=[IO.Path]::GetFileNameWithoutExtension($library)
                $headers=Invoke-Check "headers-$configuration-$name" $environment.tools.dumpbin @('/nologo','/headers',$library)
                $dirs=Invoke-Check "directives-$configuration-$name" $environment.tools.dumpbin @('/nologo','/directives',$library)
                $syms=Invoke-Check "symbols-$configuration-$name" $environment.tools.dumpbin @('/nologo','/symbols',$library)
                $definitions=@(switch($name){
                    'wgc_windows_engine' { 'wg_device_new'; 'wg_init' }
                    'wgc_windows_lwip' { 'lwip_init' }
                    'libsodium' { 'sodium_init' }
                    'engine_bridge' { 'probe_device_up' }
                    default { throw "Unexpected archive $name" }
                })
                Test-WgcEngineLibrary (Get-Content $headers -Raw) (Get-Content $dirs -Raw) `
                    (Get-Content $syms -Raw) $configuration $definitions
            }
            foreach($client in $paths[4..6]) {
                $name=[IO.Path]::GetFileNameWithoutExtension($client)
                $headers=Invoke-Check "headers-$configuration-$name" $environment.tools.dumpbin @('/nologo','/headers',$client)
                $imports=Invoke-Check "imports-$configuration-$name" $environment.tools.dumpbin @('/nologo','/imports',$client)
                $map=Join-Path $build "$name.map"
                $dlls=@(Test-WgcEngineInspection (Get-Content $headers -Raw) `
                    (Get-Content $imports -Raw) (Get-Content $map -Raw) $name $winsockExports)
                $checks.Add([pscustomobject]@{label="map-$configuration-$name";path=$map
                    sha256=(Get-FileHash $map -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')})
                Write-Output "IMPORTS $configuration $name $($dlls -join ',')"
            }
            foreach($entry in $binarySet) {
                if((Get-FileHash $entry.path -Algorithm SHA256).Hash -cne $entry.sha256){throw 'Binary changed after tests or inspection'}
            }
        }
    }
    if((Get-FileHash -LiteralPath $systemWinsock.path -Algorithm SHA256).Hash -cne $systemWinsock.sha256){
        throw 'System Winsock DLL changed after export capture'
    }
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{host=$environment.host;checks=$checks.ToArray();artifacts=$artifacts.ToArray();testResults=$results.ToArray()
        passed=$passed;failed=$failed;skipped=0;compilerLauncher=$launcher;systemWinsock=$systemWinsock} |
        ConvertTo-Json -Depth 7 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
