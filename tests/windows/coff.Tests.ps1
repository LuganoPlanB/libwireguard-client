# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $WorkDirectory,
      [Parameter(Mandatory)][string] $InputDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'CoffInspection.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$InputDirectory=[IO.Path]::GetFullPath($InputDirectory)
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$checks=[Collections.Generic.List[object]]::new()
$results=[Collections.Generic.List[object]]::new()
$passed=0;$failed=0
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$systemWinsock=$null
function Invoke-Check([string] $Label,[string] $Program,[string[]] $Arguments) {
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
    $systemDll=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WS2_32.dll'
    $systemHash=(Get-FileHash -LiteralPath $systemDll -Algorithm SHA256).Hash
    $exportLog=Invoke-Check winsock-system-exports $environment.tools.dumpbin @('/nologo','/exports',$systemDll)
    if((Get-FileHash -LiteralPath $systemDll -Algorithm SHA256).Hash -cne $systemHash){throw 'System Winsock DLL changed during export capture'}
    $systemWinsock=[pscustomobject]@{path=$systemDll;sha256=$systemHash;bytes=(Get-Item $systemDll).Length
        exports=$exportLog;exportsSha256=(Get-FileHash $exportLog -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')}
    $winsockExports=Get-Content $exportLog -Raw
    foreach($configuration in @('Debug','Release')) {
        try {
            $build=Join-Path $WorkDirectory $configuration
            $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'coff'),
                '-B',$build,'-G','Ninja',"-DCMAKE_BUILD_TYPE=$configuration","-DWGC_INPUT_DIR=$InputDirectory",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
            $junitPath=Join-Path $WorkDirectory "ctest-$configuration.xml"
            $null=Invoke-Check "ctest-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure',
                '--no-tests=error','--output-junit',$junitPath)
            [xml]$junit=Get-Content $junitPath -Raw
            $cases=@($junit.testsuite.testcase)
            $expected=@('coff_namespace_audit','coff_namespace_controls','coff_inspection_controls','coff_flat_audit','coff_negative_links')
            foreach($language in @('c','cpp')){foreach($order in @('before','after')){foreach($mode in @('inline','workers')){
                $expected+="coff_${language}_${order}_$mode"
            }}}
            if($cases.Count -ne $expected.Count -or @(Compare-Object ($expected|Sort-Object) ($cases.name|Sort-Object)).Count -ne 0 -or
                [int]$junit.testsuite.failures -ne 0 -or [int]$junit.testsuite.skipped -ne 0 -or [int]$junit.testsuite.disabled -ne 0) {
                throw 'Expected all 13 named COFF tests without skips'
            }
            if((Get-Content (Join-Path $build 'Testing/Temporary/LastTest.log') -Raw) -notmatch
                'RESULT executed=29 passed=29 failed=0 skipped=0'){throw 'Expected all 29 namespace controls'}
            if((Get-Content (Join-Path $build 'Testing/Temporary/LastTest.log') -Raw) -notmatch
                'RESULT executed=46 passed=46 failed=0 skipped=0'){throw 'Expected all 46 inspection controls'}
            if((Get-Content (Join-Path $build 'Testing/Temporary/LastTest.log') -Raw) -notmatch
                'RESULT executed=4 passed=4 failed=0 skipped=0'){throw 'Expected all four native link controls'}
            # A second full CTest pass proves controls do not reuse old scratch.
            $repeatJunit=Join-Path $WorkDirectory "ctest-repeat-$configuration.xml"
            $null=Invoke-Check "ctest-repeat-$configuration" $environment.tools.ctest @('--test-dir',$build,'--output-on-failure',
                '--no-tests=error','--output-junit',$repeatJunit)
            [xml]$repeat=Get-Content $repeatJunit -Raw
            if(@($repeat.testsuite.testcase).Count -ne $expected.Count -or [int]$repeat.testsuite.failures -ne 0 -or
                [int]$repeat.testsuite.skipped -ne 0 -or [int]$repeat.testsuite.disabled -ne 0){throw 'Repeated CTest failed or skipped cases'}
            $namespace=Join-Path $build 'namespace'
            $inventory=@(Get-Content (Join-Path $namespace 'inventory.json') -Raw | ConvertFrom-Json)
            if($inventory.Count -lt 190){throw 'Expected all engine, stack, sodium and clock members'}
            $objects=@($inventory | ForEach-Object {Join-Path $namespace $_.Output})
            $symbols=Invoke-Check "symbols-$configuration" $environment.tools.dumpbin (@('/nologo','/symbols')+$objects)
            $headers=Invoke-Check "headers-$configuration" $environment.tools.dumpbin (@('/nologo','/headers')+$objects)
            $directives=Invoke-Check "directives-$configuration" $environment.tools.dumpbin (@('/nologo','/directives')+$objects)
            $mapNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach($line in Get-Content (Join-Path $namespace 'symbols.map')) {$null=$mapNames.Add($line.Split(' ')[0])}
            $external=@([regex]::Matches((Get-Content $symbols -Raw),'(?m)^\s*[0-9A-F]+\s+[0-9A-F]+\s+\S+[^\r\n]*\b(?:Weak)?External\s+\| (\S+)') |
                ForEach-Object {$_.Groups[1].Value})
            $private=@($external | Where-Object { $_.StartsWith('wgc_private_',[StringComparison]::Ordinal) })
            $expectedSymbols=[int](($inventory.Definitions|Measure-Object -Sum).Sum+($inventory.References|Measure-Object -Sum).Sum)
            if($private.Count -ne $expectedSymbols){throw "dumpbin namespace count mismatch: $($private.Count) versus $expectedSymbols"}
            foreach($name in $external){if($mapNames.Contains($name)){throw "dumpbin found raw vendor name: $name"}}
            $headerText=Get-Content $headers -Raw
            $machines=@([regex]::Matches($headerText,'(?m)^\s*([0-9A-F]+) machine \(')|ForEach-Object {$_.Groups[1].Value})
            if($machines.Count -ne $inventory.Count -or @($machines|Where-Object {$_ -cne '8664'}).Count){throw 'Missing/mixed x64 COFF machines'}
            Test-WgcCoffDirectives (Get-Content $directives -Raw) $configuration
            $commands=@(Get-Content (Join-Path $build 'compile_commands.json') -Raw | ConvertFrom-Json)
            foreach($command in $commands) {
                Test-WgcCoffCommand $command.command $configuration
            }
            $bridgeInventoryPath=Join-Path $namespace 'consumers/inventory.json'
            $bridgeInventory=@(Get-Content $bridgeInventoryPath -Raw | ConvertFrom-Json)
            if($bridgeInventory.Count -ne 3){throw 'Expected rewritten callback bridge, stack adapter and layout object'}
            $bridgePath=Join-Path $namespace "consumers/$($bridgeInventory[0].Output)"
            $bridgeSymbols=Invoke-Check "bridge-symbols-$configuration" $environment.tools.dumpbin @('/nologo','/symbols',$bridgePath)
            $bridgeHeaders=Invoke-Check "bridge-headers-$configuration" $environment.tools.dumpbin @('/nologo','/headers',$bridgePath)
            $bridgeDirectives=Invoke-Check "bridge-directives-$configuration" $environment.tools.dumpbin @('/nologo','/directives',$bridgePath)
            $bridgeNames=@([regex]::Matches((Get-Content $bridgeSymbols -Raw),'(?m)^\s*[0-9A-F]+\s+[0-9A-F]+\s+\S+[^\r\n]*\b(?:Weak)?External\s+\| (\S+)') |
                ForEach-Object {$_.Groups[1].Value})
            foreach($name in $bridgeNames){if($mapNames.Contains($name)){throw "dumpbin found raw bridge vendor label: $name"}}
            foreach($name in @('probe_device_new','probe_device_up','probe_device_close','probe_sodium_version',
                'wgc_private_wg_init','wgc_private_wg_device_new','wgc_private_wg_device_up',
                'wgc_private_wg_device_close','wgc_private_wg_cleanup','wgc_private_sodium_version_string')) {
                if($name -cnotin $bridgeNames){throw "dumpbin missing bridge label: $name"}
            }
            $bridgeMachines=@([regex]::Matches((Get-Content $bridgeHeaders -Raw),'(?m)^\s*([0-9A-F]+) machine \('))
            if($bridgeMachines.Count -ne 1 -or $bridgeMachines[0].Groups[1].Value -cne '8664'){throw 'Bridge COFF machine mismatch'}
            Test-WgcCoffDirectives (Get-Content $bridgeDirectives -Raw) $configuration
            if((Get-FileHash $bridgePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $bridgeInventory[0].Sha256){throw 'Bridge changed after tests/inspection'}
            foreach($entry in $inventory) {
                $path=Join-Path $namespace $entry.Output
                if((Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.Sha256){throw 'Object changed after tests/inspection'}
            }
            $bundle=Join-Path $build 'wgc_coff_bundle.lib'
            $bundleHash=(Get-FileHash $bundle -Algorithm SHA256).Hash
            $bundleInventory=@(Get-Content "$bundle.inventory.json" -Raw|ConvertFrom-Json)
            if($bundleInventory.Count -ne $inventory.Count+$bridgeInventory.Count){throw 'Flat bundle member count mismatch'}
            $bundleHeaders=Invoke-Check "bundle-headers-$configuration" $environment.tools.dumpbin @('/nologo','/headers',$bundle)
            $bundleSymbols=Invoke-Check "bundle-symbols-$configuration" $environment.tools.dumpbin @('/nologo','/symbols',$bundle)
            $bundleDirectives=Invoke-Check "bundle-directives-$configuration" $environment.tools.dumpbin @('/nologo','/directives',$bundle)
            Test-WgcCoffDirectives (Get-Content $bundleDirectives -Raw) $configuration
            $bundleMembers=Invoke-Check "bundle-members-$configuration" $environment.tools.lib @('/nologo','/list',$bundle)
            $memberNames=@(Get-Content $bundleMembers|Where-Object {$_ -match '\.obj$'}|ForEach-Object {[IO.Path]::GetFileName($_)})
            if($memberNames.Count -ne $bundleInventory.Count -or @($memberNames|Sort-Object -Unique).Count -ne $memberNames.Count){throw 'Native librarian did not report unique flat members'}
            foreach($name in @('coff_c_before','coff_c_after','coff_cpp_before','coff_cpp_after')) {
                $client=Join-Path $build "$name.exe"
                $headers=Invoke-Check "client-headers-$configuration-$name" $environment.tools.dumpbin @('/nologo','/headers',$client)
                $imports=Invoke-Check "client-imports-$configuration-$name" $environment.tools.dumpbin @('/nologo','/imports',$client)
                $null=Test-WgcCoffClient (Get-Content $headers -Raw) (Get-Content $imports -Raw) `
                    (Get-Content (Join-Path $build "$name.map") -Raw) $winsockExports
                $checks.Add([pscustomobject]@{label="client-$configuration-$name";path=$client;sha256=(Get-FileHash $client -Algorithm SHA256).Hash
                    map=(Join-Path $build "$name.map");mapSha256=(Get-FileHash (Join-Path $build "$name.map") -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')})
            }
            if((Get-FileHash $bundle -Algorithm SHA256).Hash -cne $bundleHash){throw 'Bundle changed during inspection'}
            $results.Add([pscustomobject]@{configuration=$configuration;executed=13;passed=13;failed=0;skipped=0;identities=$cases.name
                members=$inventory.Count;privateSymbols=$private.Count;junit=$junitPath;junitSha256=(Get-FileHash $junitPath -Algorithm SHA256).Hash
                inventory=(Join-Path $namespace 'inventory.json');inventorySha256=(Get-FileHash (Join-Path $namespace 'inventory.json') -Algorithm SHA256).Hash
                bridge=$bridgePath;bridgeSha256=$bridgeInventory[0].Sha256
                bundle=$bundle;bundleSha256=$bundleHash;bundleMembers=$bundleInventory.Count
                repeatJunit=$repeatJunit;repeatJunitSha256=(Get-FileHash $repeatJunit -Algorithm SHA256).Hash
                observedAt=[DateTime]::UtcNow.ToString('o')})
            $passed++;Write-Output "PASS coff-$configuration members=$($inventory.Count) private-symbols=$($private.Count)"
        } catch { $failed++;Write-Output "FAIL coff-${configuration}: $($_.Exception.Message)" }
    }
    if((Get-FileHash -LiteralPath $systemWinsock.path -Algorithm SHA256).Hash -cne $systemWinsock.sha256){throw 'System Winsock DLL changed after inspection'}
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{host=$environment.host;checks=$checks.ToArray();testResults=$results.ToArray();passed=$passed;failed=$failed;skipped=0
        compilerLauncher=$launcher;systemWinsock=$systemWinsock} | ConvertTo-Json -Depth 7 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
