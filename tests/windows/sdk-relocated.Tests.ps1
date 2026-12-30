# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$InputDirectory,
      [Parameter(Mandatory)][string]$SourceManifest,
      [Parameter(Mandatory)][string]$GoProxyDirectory,
      [string]$Version='0.1.9')
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory) -or
    (Split-Path $root -Parent) -ine (Split-Path $WorkDirectory -Parent) -or (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    throw 'Use a new absolute work directory beside an owned transferred source tree (without .git)'
}
Import-Module (Join-Path $root 'ci/windows/Environment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'CoffInspection.psm1') -Force
Add-Type -Path (Join-Path $root 'cmake/windows/CoffPackage.cs')
$environment=Initialize-WgcWindowsEnvironment
$go=(Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$proxy=(Resolve-Path -LiteralPath $GoProxyDirectory).Path
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$checks=[Collections.Generic.List[object]]::new()
$binaries=[Collections.Generic.List[object]]::new()
$previousCurrentDirectory=[Environment]::CurrentDirectory
$previous=@{}
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED',
    'WGC_RELOCATED_MANIFEST','WGC_HIDDEN_SOURCE','WGC_HIDDEN_BUILD')) {
    $previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')
}
$producer=Join-Path $WorkDirectory 'producer-sdk'
$hiddenSource="$root.producer-hidden"
$hiddenBuild="$producer.producer-hidden"
$sourceMoved=$false;$buildMoved=$false
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
function Get-ControlDiagnostic([ValidateSet('cmake-crt','explicit-crt','cmake-missing','explicit-missing')][string]$Kind,[string]$Library) {
    # CMake can wrap at any space in the path or diagnostic. Preserve the full
    # expected archive identity, accepting native/slash paths and whitespace.
    $path=[regex]::Escape($Library.Replace('\','/')).Replace('/','[\\/]').Replace('\ ','\s+')
    switch($Kind) {
        cmake-crt {return '(?is)WGC_SDK:\s+set\s+CMAKE_MSVC_RUNTIME_LIBRARY\s+to\s+MultiThreaded\s+before\s+creating\s+consumers'}
        explicit-crt {return '(?im)^[^\r\n]*(?<![a-z0-9_.-])wireguard-client\.lib\([^\r\n)]+\)[ \t]*:[ \t]*error[ \t]+LNK2038:[^\r\n]*\bRuntimeLibrary\b(?=[^\r\n]*MT_StaticRelease)(?=[^\r\n]*MD_DynamicRelease)[^\r\n]*\r?$'}
        cmake-missing {return "(?is)File\s+or\s+directory\s+$path\s+referenced\s+by\s+variable\s+wgc_library\s+does\s+not\s+exist\s*!"}
        explicit-missing {return "(?is)\bLNK1181:\s+cannot\s+open\s+input\s+file\s+['`"]$path['`"]"}
    }
}
function Invoke-Check([string]$Label,[string]$Program,[string[]]$Arguments,[string]$Failure='') {
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path;
        exit=$code;expectedFailure=$Failure;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;
        sha256=(Get-FileHash -LiteralPath $log -Algorithm SHA256).Hash})
    if($Failure) {
        if($code -eq 0 -or (Get-Content -LiteralPath $log -Raw) -notmatch $Failure){throw "Control failed: $Label; see $log"}
    } elseif($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
function Assert-Hidden {
    if((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $producer)) {throw 'Original producer paths still accessible'}
}
function Inspect-Consumer([string]$Name,[string]$Binary,[string]$Map) {
    $headers=Invoke-Check "$Name-headers" $environment.tools.dumpbin @('/nologo','/headers',$Binary)
    $imports=Invoke-Check "$Name-imports" $environment.tools.dumpbin @('/nologo','/imports',$Binary)
    $machines=@([regex]::Matches((Get-Content -LiteralPath $headers -Raw),'(?im)^\s*([0-9a-f]+) machine \('))
    if($machines.Count -ne 1 -or $machines[0].Groups[1].Value -cne '8664'){throw 'Consumer is not native x64'}
    $dlls=@([regex]::Matches((Get-Content -LiteralPath $imports -Raw),'(?im)^\s*([a-z0-9_.-]+\.dll)\s*$') |
        ForEach-Object {$_.Groups[1].Value.ToUpperInvariant()} | Sort-Object -Unique)
    if('KERNEL32.DLL' -cnotin $dlls -or 'WS2_32.DLL' -cnotin $dlls){throw 'Missing system import observations'}
    foreach($dll in $dlls) {
        if($dll -cnotin @('KERNEL32.DLL','WS2_32.DLL','ADVAPI32.DLL','API-MS-WIN-CORE-SYNCH-L1-2-0.DLL')) {
            throw "Undeclared consumer DLL dependency: $dll"
        }
    }
    $mapping=Get-Content -LiteralPath $Map -Raw
    foreach($symbol in @('wgc_open','wgc_dial_hostname','wgc_private_sodium_init','wgc_private_lwip_init','wgc_private_wg_device_new')) {
        if($mapping -notmatch ('(?im)^\s*[0-9a-f]+:[0-9a-f]+\s+'+[regex]::Escape($symbol)+'\s+[^\r\n]*\bwireguard-client:[^\s]+\s*$')) {
            throw "Missing installed archive origin: $symbol"
        }
    }
    if($mapping -match '(?i)\b(?:libsodium|wgc_windows_engine|wgc_windows_lwip):|wintun|tap-windows|libssl|libcrypto|\bgetaddrinfo\b|\bgethostbyname\b') {
        throw 'Private dependency or host resolver linked into consumer'
    }
    foreach($path in @($Binary,$Map)) {
        [WgcCoffPackage]::NoProducerPaths([IO.File]::ReadAllBytes($path),[string[]]@($root,$producer,$hiddenSource,$hiddenBuild,$InputDirectory))
    }
    $binaries.Add([pscustomobject]@{name=$Name;binary=$Binary;bytes=(Get-Item -LiteralPath $Binary).Length;
        sha256=(Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash;map=$Map;
        mapSha256=(Get-FileHash -LiteralPath $Map -Algorithm SHA256).Hash;imports=$dlls})
}
Push-Location -LiteralPath $WorkDirectory
[Environment]::CurrentDirectory=$WorkDirectory
try {
    if((Test-Path -LiteralPath $hiddenSource) -or (Test-Path -LiteralPath $hiddenBuild)){throw 'Hidden-tree destination already exists'}
    $sdkLog=Invoke-Check sdk-package (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-NonInteractive',
        '-File',(Join-Path $root 'tests/windows/sdk.Tests.ps1'),'-WorkDirectory',$producer,'-InputDirectory',$InputDirectory,
        '-SourceManifest',$SourceManifest,'-Version',$Version)
    if((Get-Content -LiteralPath $sdkLog -Raw) -notmatch 'RESULT executed=86 passed=86 failed=0 skipped=0') {
        throw 'Fresh SDK installation gate did not execute all 86 cases'
    }
    $package=Get-Content -LiteralPath (Join-Path $producer 'package.json') -Raw | ConvertFrom-Json
    $zip=Join-Path $WorkDirectory 'qualified Release.zip'
    Copy-Item -LiteralPath $package.path -Destination $zip
    if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $package.sha256){throw 'Release zip copy hash mismatch'}
    $sdk=Join-Path $WorkDirectory 'relocated SDK with spaces'
    Expand-Archive -LiteralPath $zip -DestinationPath $sdk
    $inventory=Get-Content -LiteralPath (Join-Path $sdk 'share/wireguard-client/SHA256SUMS')
    foreach($line in $inventory) {
        if($line -notmatch '^([0-9a-f]{64})  (.+)$'){throw 'Malformed SDK inventory'}
        if((Get-FileHash -LiteralPath (Join-Path $sdk $Matches[2]) -Algorithm SHA256).Hash -ine $Matches[1]){throw 'Relocated SDK checksum mismatch'}
    }
    $consumer=Join-Path $WorkDirectory 'standalone consumer sources'
    $null=New-Item -ItemType Directory -Path $consumer
    foreach($file in @('c17.c','main.cpp','network.cpp','network.hpp','profile.h','transitions.hpp')) {
        Copy-Item -LiteralPath (Join-Path $sdk "share/wireguard-client/examples/portable-client/$file") -Destination $consumer
    }
    Copy-Item -LiteralPath (Join-Path $sdk 'source/tests/distribution/windows-consumer.cmake') -Destination (Join-Path $consumer 'CMakeLists.txt')
    Move-Item -LiteralPath $producer -Destination $hiddenBuild
    $buildMoved=$true
    Move-Item -LiteralPath $root -Destination $hiddenSource
    $sourceMoved=$true
    Assert-Hidden
    $cmakeBuild=Join-Path $WorkDirectory 'cmake consumers'
    $cmakeArguments=@('-S',$consumer,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',"-DCMAKE_PREFIX_PATH=$sdk",
        "-DWireGuardClient_DIR=$(Join-Path $sdk 'lib/cmake/WireGuardClient')","-DWGC_EXPECTED_ARCHIVE=$(Join-Path $sdk 'lib/wireguard-client.lib')",
        '-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF','-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF',
        '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',"-DWGC_PRODUCER_SOURCE=$root","-DWGC_PRODUCER_BUILD=$producer",
        "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
    $null=Invoke-Check cmake-configure $environment.tools.cmake ($cmakeArguments+@('-B',$cmakeBuild))
    $null=Invoke-Check cmake-build $environment.tools.cmake @('--build',$cmakeBuild,'--verbose')
    $commands=@(Get-Content -LiteralPath (Join-Path $cmakeBuild 'compile_commands.json') -Raw | ConvertFrom-Json)
    if($commands.Count -ne 3){throw 'Expected three standalone consumer translation units'}
    foreach($command in $commands) {
        Test-WgcCoffCommand $command.command Release
        [WgcCoffPackage]::NoProducerPaths([Text.Encoding]::UTF8.GetBytes($command.command),
            [string[]]@($root,$producer,$hiddenSource,$hiddenBuild,$InputDirectory))
        $standard=if($command.file.EndsWith('.c')){'c17'}else{'c++20'}
        $standards=[regex]::Matches($command.command,'(?:^|\s)[/-]std:([^\s]+)')
        if($standards.Count -ne 1 -or $standards[0].Groups[1].Value -cne $standard){throw 'Consumer standard mismatch'}
    }
    Inspect-Consumer cmake-c17 (Join-Path $cmakeBuild 'consumer_c17.exe') (Join-Path $cmakeBuild 'consumer_c17.map')
    Inspect-Consumer cmake-cpp20 (Join-Path $cmakeBuild 'consumer_cpp20.exe') (Join-Path $cmakeBuild 'consumer_cpp20.map')
    $explicit=Join-Path $WorkDirectory 'explicit consumers'
    $null=New-Item -ItemType Directory -Path $explicit
    $objects=@{}
    $compiler=$environment.tools.cl;$compilePrefix=@()
    if($null -ne $cache){$compiler=$cache.Source;$compilePrefix=@($environment.tools.cl)}
    foreach($source in @('c17.c','main.cpp','network.cpp')) {
        $object=Join-Path $explicit "$source.obj"
        $standard=if($source.EndsWith('.c')){'c17'}else{'c++20'}
        $arguments=@('/nologo',"/std:$standard",'/MT','/O2','/DNDEBUG','/W4','/WX','/c',
            "/I$(Join-Path $sdk 'include')","/I$consumer",(Join-Path $consumer $source),"/Fo$object")
        if($standard -eq 'c++20'){$arguments+=@('/EHsc','/permissive-','/Zc:__cplusplus')}
        $null=Invoke-Check "explicit-compile-$source" $compiler ($compilePrefix+$arguments)
        $objects[$source]=$object
    }
    $library=Join-Path $sdk 'lib/wireguard-client.lib'
    $libraryHash=(Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash
    $systemLibraries=@('ws2_32.lib','synchronization.lib','advapi32.lib','uuid.lib')
    foreach($language in @('c17','cpp20')) {
        $inputs=if($language -eq 'c17'){@($objects['c17.c'])}else{@($objects['main.cpp'],$objects['network.cpp'])}
        $binary=Join-Path $explicit "$language.exe"
        $map=Join-Path $explicit "$language.map"
        $null=Invoke-Check "explicit-link-$language" $environment.tools.cl (@('/nologo','/MT')+$inputs+@($library)+$systemLibraries+@("/Fe$binary",'/link',"/MAP:$map"))
        Inspect-Consumer "explicit-$language" $binary $map
    }
    # Each control is independent of the successful consumer build and must
    # fail at its documented package/configuration or linker boundary.
    $null=Invoke-Check wrong-crt-cmake $environment.tools.cmake ($cmakeArguments+@('-B',
        (Join-Path $WorkDirectory 'wrong CRT configure'),'-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL')) (Get-ControlDiagnostic cmake-crt $library)
    $wrongObjects=[Collections.Generic.List[string]]::new()
    foreach($source in @('main.cpp','network.cpp')) {
        $object=Join-Path $explicit "wrong-crt-$source.obj"
        $null=Invoke-Check "wrong-crt-compile-$source" $compiler ($compilePrefix+@('/nologo','/std:c++20','/MD','/EHsc','/permissive-','/c',
            "/I$(Join-Path $sdk 'include')","/I$consumer",(Join-Path $consumer $source),"/Fo$object"))
        $directives=Invoke-Check "wrong-crt-directives-$source" $environment.tools.dumpbin @('/nologo','/directives',$object)
        $directiveText=Get-Content -LiteralPath $directives -Raw
        if(-not $directiveText.Contains('RuntimeLibrary=MD_DynamicRelease') -or $directiveText.Contains('RuntimeLibrary=MT_StaticRelease')) {
            throw 'Both wrong-CRT consumer objects must use MD_DynamicRelease'
        }
        $wrongObjects.Add($object)
    }
    $null=Invoke-Check wrong-crt-explicit $environment.tools.cl (@('/nologo','/MD')+$wrongObjects.ToArray()+@($library)+$systemLibraries+@(
        "/Fe$(Join-Path $explicit 'wrong-crt.exe')")) (Get-ControlDiagnostic explicit-crt $library)
    Move-Item -LiteralPath $library -Destination "$library.absent"
    try {
        $null=Invoke-Check missing-library-cmake $environment.tools.cmake ($cmakeArguments+@('-B',
            (Join-Path $WorkDirectory 'missing library configure'))) (Get-ControlDiagnostic cmake-missing $library)
        $null=Invoke-Check missing-library-explicit $environment.tools.cl (@('/nologo','/MT',$objects['c17.c'],$library)+$systemLibraries+@(
            "/Fe$(Join-Path $explicit 'missing-library.exe')")) (Get-ControlDiagnostic explicit-missing $library)
    } finally {Move-Item -LiteralPath "$library.absent" -Destination $library}
    if((Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash -cne $libraryHash){throw 'SDK archive changed during controls'}
    Assert-Hidden
    $manifest=Join-Path $WorkDirectory 'consumers.json'
    $binaries | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifest
    $env:WGC_RELOCATED_MANIFEST=$manifest;$env:WGC_HIDDEN_SOURCE=$root;$env:WGC_HIDDEN_BUILD=$producer
    $env:GOPROXY=([uri]$proxy).AbsoluteUri;$env:GOSUMDB='off';$env:GOTOOLCHAIN='local';$env:CGO_ENABLED='0'
    $env:GOMODCACHE=Join-Path $WorkDirectory 'gomod';$env:GOCACHE=Join-Path $WorkDirectory 'gocache'
    Push-Location -LiteralPath (Join-Path $sdk 'source/tests/interop')
    try {
        $versionLog=Invoke-Check go-version $go @('version')
        if((Get-Content -LiteralPath $versionLog -Raw) -notmatch 'windows/amd64'){throw 'Native Windows amd64 Go required'}
        $null=Invoke-Check go-download $go @('mod','download')
        $verify=Invoke-Check go-verify $go @('mod','verify')
        if((Get-Content -LiteralPath $verify -Raw) -notmatch 'all modules verified'){throw 'Pinned Go modules not verified'}
        $peerLog=Invoke-Check peer-receipts $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestSDKRelocated$','.')
    } finally {Pop-Location}
    $events=@(Get-Content -LiteralPath $peerLog | ForEach-Object {$_ | ConvertFrom-Json})
    $passed=@($events | Where-Object {$_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test'})
    if($passed.Count -ne 9 -or @($events | Where-Object {$_.Action -in @('fail','skip')}).Count) {throw 'Expected nine Go identities and no failures/skips'}
    $peerText=Get-Content -LiteralPath $peerLog -Raw
    foreach($binary in $binaries) {
        foreach($inline in @('1','0')) {
            if(@($passed | Where-Object Test -CEQ "TestSDKRelocated/$($binary.name)-inline$inline").Count -ne 1) {throw 'Missing owned-peer consumer case'}
        }
        if(-not $peerText.Contains("RESULT relocated-binary name=$($binary.name) sha256=$($binary.sha256.ToLowerInvariant())")) {throw 'Executed consumer hash missing'}
    }
    if([regex]::Matches($peerText,'RESULT relocated-case name=').Count -ne 8 -or $peerText -notmatch 'RESULT peer-binary sha256=') {
        throw 'Expected independent byte/hash receipts and current peer hash'
    }
    Assert-Hidden
    Write-Output 'RESULT relocated-consumers consumers=4 peer_cases=8 passed=8 failed=0 skipped=0 controls=4 hidden=verified sdk_gate=86/86'
} finally {
    if($sourceMoved){Move-Item -LiteralPath $hiddenSource -Destination $root}
    if($buildMoved){Move-Item -LiteralPath $hiddenBuild -Destination $producer}
    foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    [Environment]::CurrentDirectory=$previousCurrentDirectory
    Pop-Location
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
    $binaries | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDirectory 'consumer-artifacts.json')
}
