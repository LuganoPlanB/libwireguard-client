# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$InputDirectory,
      [Parameter(Mandatory)][string]$SourceManifest,
      [string]$Version = '')
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffPackage.cs')
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$personalRoots=[string[]]@([Environment]::GetFolderPath('UserProfile'),[Environment]::GetFolderPath('LocalApplicationData'),
    [Environment]::GetFolderPath('ApplicationData'),[IO.Path]::GetTempPath() | Where-Object {$_} | Sort-Object -Unique)
$environment=Initialize-WgcWindowsEnvironment
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$checks=[Collections.Generic.List[object]]::new()
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$sourcePaths=@(Get-Content -LiteralPath $SourceManifest | Where-Object {$_})
if(-not $Version){$Version=$env:WGC_VERSION}
if(-not $Version) {
    $Version=(Select-String -Path (Join-Path $root 'CMakeLists.txt') -Pattern 'set\(WGC_VERSION "([^"]+)"').Matches[0].Groups[1].Value
}
if($Version -notmatch '^\d+\.\d+\.\d+$'){throw 'Version must be numeric major.minor.patch without a tag prefix'}
function Invoke-Check([string]$Label,[string]$Program,[string[]]$Arguments,[string]$Failure='') {
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($Failure) {
        if($code -eq 0 -or (Get-Content -LiteralPath $log -Raw) -notmatch $Failure) {
            throw "Control failed: $Label; see $log"
        }
    } elseif($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
function Get-SafePackagePath([string]$Prefix,[string]$Relative) {
    if([IO.Path]::IsPathRooted($Relative) -or $Relative -match '[\\:;]|(^|/)(\.?\.?|\.git|\.gestalt|\.env[^/]*|id_rsa|id_ed25519|credentials?|\.aws|\.ssh)(/|$)|\.(pem|pfx|p12|key)$') {
        throw 'WGC_SDK_CHECK: invalid or forbidden installed path'
    }
    $prefixFull=[IO.Path]::GetFullPath($Prefix)
    if((Get-Item -LiteralPath $prefixFull -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'WGC_SDK_CHECK: installed directory or file link forbidden'
    }
    $path=[IO.Path]::GetFullPath((Join-Path $prefixFull $Relative))
    if(-not $path.StartsWith($prefixFull+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'WGC_SDK_CHECK: installed path escapes prefix'
    }
    $component=$path
    while($component -cne $prefixFull) {
        if((Test-Path -LiteralPath $component) -and
            ((Get-Item -LiteralPath $component -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'WGC_SDK_CHECK: installed directory or file link forbidden'
        }
        $component=[IO.Path]::GetDirectoryName($component)
    }
    return $path
}
function Assert-BuildInfo([string]$Info,[string]$Configuration,[string]$ExpectedVersion) {
    $runtime=if($Configuration -eq 'Debug'){'MultiThreadedDebug'}else{'MultiThreaded'}
    $fields=@{'SDK version'="$ExpectedVersion (experimental; production gates remain open)";
        Configuration=$Configuration;CRT=$runtime}
    foreach($name in $fields.Keys) {
        # Match complete, unique fields with either native CRLF or LF. Keep
        # the original bytes intact for checksum verification and evidence.
        $matches=[regex]::Matches($Info,'(?m)^'+[regex]::Escape($name)+': ([^\r\n]*)\r?$')
        if($matches.Count -ne 1 -or $matches[0].Groups[1].Value -cne $fields[$name]) {
            throw 'WGC_SDK_CHECK: stale version or CRT metadata'
        }
    }
}
function Assert-Package([string]$Prefix,[string]$Configuration,[string]$Directives) {
    $data=Join-Path $Prefix 'share/wireguard-client'
    $manifest=Join-Path $data 'SHA256SUMS'
    $entries=@{}
    foreach($line in Get-Content -LiteralPath $manifest) {
        if($line -notmatch '^([0-9a-f]{64})  (.+)$'){throw 'WGC_SDK_CHECK: malformed checksum'}
        $relative=$Matches[2];$digest=$Matches[1]
        $path=Get-SafePackagePath $Prefix $relative
        if($entries.ContainsKey($relative)) {
            throw 'WGC_SDK_CHECK: invalid checksum path'
        }
        $entries[$relative]=$digest
        if(-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $digest) {
            throw "WGC_SDK_CHECK: checksum mismatch $relative"
        }
    }
    $files=@(Get-ChildItem -LiteralPath $Prefix -File -Force -Recurse)
    if($entries.Count -ne $files.Count-1){throw 'WGC_SDK_CHECK: unlisted installed files'}
    foreach($file in $files) {
        $relative=[IO.Path]::GetRelativePath($Prefix,$file.FullName).Replace('\','/')
        $null=Get-SafePackagePath $Prefix $relative
        if($relative -ne 'share/wireguard-client/SHA256SUMS' -and -not $entries.ContainsKey($relative)) {
            throw 'WGC_SDK_CHECK: unlisted installed file'
        }
    }
    foreach($path in @('include/wireguard_client.h','lib/wireguard-client.lib',
        'lib/cmake/WireGuardClient/WireGuardClientConfig.cmake',
        'lib/cmake/WireGuardClient/WireGuardClientConfigVersion.cmake',
        'share/wireguard-client/LICENSE','share/wireguard-client/deps.lock',
        'share/wireguard-client/licenses/noisetun.LICENSE','share/wireguard-client/licenses/noisetun.NOTICE',
        'share/wireguard-client/licenses/lwip.COPYING','share/wireguard-client/licenses/libsodium.LICENSE',
        'share/wireguard-client/licenses/libsodium.AUTHORS','share/wireguard-client/sbom.cdx.json',
        'share/wireguard-client/docs/sdk.md','share/wireguard-client/patches/SecureTeardown.cmake',
        'share/wireguard-client/examples/portable-client/c17.c','source/source-files.txt')) {
        if(-not $entries.ContainsKey($path)){throw "WGC_SDK_CHECK: missing redistribution material $path"}
    }
    $installedSources=@(Get-Content (Join-Path $Prefix 'source/source-files.txt'))
    if(Compare-Object $sourcePaths $installedSources){throw 'WGC_SDK_CHECK: source inventory mismatch'}
    foreach($path in $sourcePaths) {
        $null=Get-SafePackagePath $root $path
        $installedPath=Get-SafePackagePath $Prefix "source/$path"
        if((Get-FileHash -LiteralPath (Join-Path $root $path) -Algorithm SHA256).Hash -cne
            (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash) {
            throw "WGC_SDK_CHECK: source bytes mismatch $path"
        }
    }
    $lock=Get-Content (Join-Path $data 'deps.lock') -Raw | ConvertFrom-Json
    $bom=Get-Content (Join-Path $data 'sbom.cdx.json') -Raw | ConvertFrom-Json
    if($bom.metadata.component.version -cne $version -or $bom.components.Count -ne 3){throw 'WGC_SDK_CHECK: stale SBOM'}
    foreach($dependency in $lock.dependencies) {
        if((Get-FileHash (Join-Path $Prefix "source/inputs/$($dependency.archive)") -Algorithm SHA256).Hash -ine $dependency.sha256) {
            throw 'WGC_SDK_CHECK: dependency bytes mismatch'
        }
        $component=@($bom.components | Where-Object name -CEQ $dependency.name)
        if($component.Count -ne 1 -or $component[0].version -cne $dependency.revision -or
            $component[0].hashes[0].content -cne $dependency.sha256){throw 'WGC_SDK_CHECK: stale dependency SBOM'}
        foreach($license in $dependency.licenses) {
            $notice=Join-Path $data "licenses/$($dependency.name).$($license.path)"
            if((Get-FileHash -LiteralPath $notice -Algorithm SHA256).Hash -ine $license.sha256) {
                throw 'WGC_SDK_CHECK: notice bytes mismatch'
            }
        }
    }
    $info=Get-Content (Join-Path $data 'build-info.txt') -Raw
    Assert-BuildInfo $info $Configuration $Version
    if(-not $info.Contains('Sodium diagnostics: relative source paths (/FC disabled before compilation)')) {
        throw 'WGC_SDK_CHECK: missing package compilation metadata'
    }
    $config=Get-Content (Join-Path $Prefix 'lib/cmake/WireGuardClient/WireGuardClientConfig.cmake') -Raw
    $versionConfig=Get-Content (Join-Path $Prefix 'lib/cmake/WireGuardClient/WireGuardClientConfigVersion.cmake') -Raw
    if(-not $versionConfig.Contains("set(PACKAGE_VERSION `"$Version`")")){throw 'WGC_SDK_CHECK: stale CMake version'}
    $metadata=@($info,(Get-Content (Join-Path $data 'sbom.cdx.json') -Raw)) +
        @(Get-ChildItem (Join-Path $Prefix 'lib/cmake') -File -Recurse | ForEach-Object {Get-Content -LiteralPath $_.FullName -Raw})
    foreach($text in $metadata) {
        foreach($producer in @($root,$WorkDirectory,$InputDirectory,$SourceManifest)) {
            $variants=@($producer,$producer.Replace('\','/'),$producer.Replace('\','\\'))
            foreach($variant in $variants) {
                if($text.IndexOf($variant,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    throw 'WGC_SDK_CHECK: producer path leaked'
                }
            }
        }
    }
    if($config -match 'sodium|private-deps|wgc_client_objects'){throw 'WGC_SDK_CHECK: private dependency leaked'}
    try {
        [WgcCoffPackage]::NoProducerPaths([IO.File]::ReadAllBytes((Join-Path $Prefix 'lib/wireguard-client.lib')),
            [string[]]@($root,$WorkDirectory,$InputDirectory))
    } catch {throw 'WGC_SDK_CHECK: producer path in archive'}
    try {
        [WgcCoffPackage]::NoPersonalPaths([IO.File]::ReadAllBytes((Join-Path $Prefix 'lib/wireguard-client.lib')),$personalRoots)
    } catch {throw 'WGC_SDK_CHECK: personal or temporary path in archive'}
    $directivesText=Get-Content -LiteralPath $Directives -Raw
    $expected=if($Configuration -eq 'Debug'){'LIBCMTD'}else{'LIBCMT'}
    $runtimeLibraries=@([regex]::Matches($directivesText,'(?i)/DEFAULTLIB:"?(LIBCMTD?|MSVCRTD?)\b') |
        ForEach-Object {$_.Groups[1].Value.ToUpperInvariant()} | Sort-Object -Unique)
    if($runtimeLibraries.Count -ne 1 -or $runtimeLibraries[0] -cne $expected){throw 'WGC_SDK_CHECK: mixed CRT directives'}
}
$passed=0
try {
    $packageControls=Invoke-Check package-path-controls (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile',
        '-NonInteractive','-File',(Join-Path $PSScriptRoot 'package-paths.Tests.ps1'))
    if((Get-Content -LiteralPath $packageControls -Raw) -notmatch 'RESULT executed=32 passed=32 failed=0 skipped=0') {
        throw 'Expected all 32 package path controls'
    }
    $passed+=32
    foreach($configuration in @('Debug','Release')) {
        foreach($lineEnding in @("`n","`r`n")) {
            $runtime=if($configuration -eq 'Debug'){'MultiThreadedDebug'}else{'MultiThreaded'}
            $info=@("SDK version: $Version (experimental; production gates remain open)",
                "Configuration: $configuration","CRT: $runtime") -join $lineEnding
            Assert-BuildInfo $info $configuration $Version
            $passed++;Write-Output "PASS metadata-format-$configuration-$($lineEnding.Length)"
            foreach($field in @('SDK version','Configuration','CRT')) {
                $stale=[regex]::Replace($info,'(?m)^'+[regex]::Escape($field)+': [^\r\n]*',"${field}: stale")
                $rejected=$false
                try {Assert-BuildInfo $stale $configuration $Version} catch {
                    if($_.Exception.Message -cne 'WGC_SDK_CHECK: stale version or CRT metadata'){throw};$rejected=$true
                }
                if(-not $rejected){throw "Stale $field metadata accepted"}
                $passed++;Write-Output "PASS metadata-reject-$configuration-$($lineEnding.Length)-$field"
            }
        }
    }
    # Exercise the install module directly so rejected manifests do not rebuild
    # the production archive. Native input paths remain backslash-separated.
    $fixture=Join-Path $WorkDirectory 'install controls'
    $null=New-Item -ItemType Directory -Path $fixture
    $required=@('LICENSE','deps.lock','include/wireguard_client.h',
        'cmake/windows/Install.cmake','cmake/windows/WireGuardClientConfig.cmake.in')
    foreach($path in $required) {
        $destination=Join-Path $fixture $path
        $null=New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force
        Copy-Item -LiteralPath (Join-Path $root $path) -Destination $destination
    }
    @'
cmake_minimum_required(VERSION 3.20)
project(InstallControls VERSION 0.1.0 LANGUAGES NONE)
set(WIN32 TRUE)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
set(WGC_ARCHIVE_PATH "${CMAKE_BINARY_DIR}/wireguard-client.lib")
file(WRITE "${WGC_ARCHIVE_PATH}" "synthetic install control\n")
include("${CMAKE_SOURCE_DIR}/cmake/windows/Install.cmake")
'@ | Set-Content (Join-Path $fixture 'CMakeLists.txt')
    $fixtureManifest=Join-Path $WorkDirectory 'install-control-files.txt'
    $validPaths=@('CMakeLists.txt')+$required
    $validPaths | Set-Content -LiteralPath $fixtureManifest
    $controlArguments=@('-S',$fixture,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
        "-DWGC_INPUT_DIR=$InputDirectory","-DWGC_SOURCE_MANIFEST=$fixtureManifest")
    $fixtureBuild=Join-Path $WorkDirectory 'install-control-valid'
    $null=Invoke-Check install-path-configure $environment.tools.cmake ($controlArguments+@('-B',$fixtureBuild))
    $null=Invoke-Check install-native-paths $environment.tools.cmake @('--install',$fixtureBuild,
        '--prefix',(Join-Path $WorkDirectory 'install-control-prefix'))
    $passed++;Write-Output 'PASS install-native-paths'
    $outside=Join-Path $WorkDirectory 'outside.txt'
    [IO.File]::WriteAllText($outside,'synthetic outside control')
    [IO.File]::WriteAllText((Join-Path $fixture 'credential.key'),'synthetic credential control')
    $null=New-Item -ItemType Junction -Path (Join-Path $fixture 'linked') -Target $WorkDirectory
    try {
        foreach($control in @('traversal','credential','parent-link')) {
            $extra=@{traversal='../outside.txt';credential='credential.key';'parent-link'='linked/outside.txt'}[$control]
            ($validPaths+@($extra)) | Set-Content -LiteralPath $fixtureManifest
            $null=Invoke-Check "install-reject-$control" $environment.tools.cmake ($controlArguments+@('-B',
                (Join-Path $WorkDirectory "install-control-$control"))) 'WGC_SDK: (invalid source inventory path|source escapes producer checkout|source inventory links are forbidden)'
            $passed++;Write-Output "PASS install-reject-$control"
        }
        $rejected=$false
        try {$null=Get-SafePackagePath $fixture 'linked/outside.txt'} catch {
            if($_.Exception.Message -cne 'WGC_SDK_CHECK: installed directory or file link forbidden'){throw};$rejected=$true
        }
        if(-not $rejected){throw 'Package accepted a parent directory link'}
        $passed++;Write-Output 'PASS package-reject-parent-link'
    } finally {
        Remove-Item -LiteralPath (Join-Path $fixture 'linked')
        $validPaths | Set-Content -LiteralPath $fixtureManifest
    }
    foreach($configuration in @('Debug','Release')) {
        $build=Join-Path $WorkDirectory "build-$configuration"
        $prefix=Join-Path $WorkDirectory "SDK $configuration"
        $null=Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S',$root,'-B',$build,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",
            "-DWGC_VERSION=$Version",
            "-DWGC_SOURCE_MANIFEST=$SourceManifest",'-DCMAKE_INSTALL_LIBDIR=lib',
            "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $buildLog=Invoke-Check "build-$configuration" $environment.tools.cmake @('--build',$build,'--verbose')
        $sodiumTemp=(Join-Path $build 'private-deps/tool-temp').Replace('\','/')
        $normalizedBuildLog=(Get-Content -LiteralPath $buildLog -Raw).Replace('\','/')
        if(-not $normalizedBuildLog.Contains("TEMP=$sodiumTemp") -or -not $normalizedBuildLog.Contains("TMP=$sodiumTemp") -or
            -not (Test-Path -LiteralPath $sodiumTemp -PathType Container)) {
            throw 'Sodium producer tools did not receive scoped TEMP and TMP'
        }
        $passed++;Write-Output "PASS sodium-scoped-temp-$configuration"
        $sodiumCommands=@(Get-Content -LiteralPath $buildLog | Where-Object {$_ -match '(?i)\bCL\.exe\b' -and $_.Contains('/D SODIUM_STATIC')})
        if($sodiumCommands.Count -eq 0){throw 'Missing native sodium compiler command evidence'}
        foreach($command in $sodiumCommands) {
            $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
            $definition=if($configuration -eq 'Debug'){'_DEBUG'}else{'NDEBUG'}
            if($command -match '(?:^|\s)/FC(?=\s|$)' -or $command -notmatch "(?:^|\s)/$crt(?=\s|$)" -or
                -not $command.Contains("/D $definition ") -or $command -notmatch '(?:^|\s)/Zi(?=\s|$)' -or
                -not $command.Contains('..\..\..\..\src\libsodium\')) {
                throw 'Sodium package compilation changed CRT/assertions/debug information or retained full source paths'
            }
        }
        if((Get-Content -LiteralPath $buildLog -Raw) -notmatch 'WGC_SODIUM_PACKAGE: UseFullPaths=false') {
            throw 'Package source-path import did not run'
        }
        $passed++;Write-Output "PASS sodium-relative-source-$configuration"
        $probe=Join-Path $WorkDirectory 'assert-source.c'
        @'
#include <assert.h>
#include <wchar.h>
#define WGC_WIDE2(x) L##x
#define WGC_WIDE(x) WGC_WIDE2(x)
const wchar_t *wgc_assert_source_file(void) { return WGC_WIDE(__FILE__); }
int wgc_assert_source_value(int value) { assert(value != 17); return value + 1; }
'@ | Set-Content -LiteralPath $probe
        Push-Location -LiteralPath $WorkDirectory
        try {
            foreach($fullPaths in @($false,$true)) {
                $probeObject=Join-Path $WorkDirectory "assert-source-$configuration-$fullPaths.obj"
                $crt=if($configuration -eq 'Debug'){'/MTd'}else{'/MT'}
                $arguments=@('/nologo','/std:c17',$crt,'/Od','/c','assert-source.c',"/Fo$probeObject")
                if($fullPaths){$arguments+='/FC'}
                $null=Invoke-Check "assert-source-$configuration-$fullPaths" $environment.tools.cl $arguments
                $hasProducerPath=$false
                $probeBytes=[IO.File]::ReadAllBytes($probeObject)
                if([BitConverter]::ToUInt16($probeBytes,0) -ne 0x8664){throw 'Expected ordinary x64 probe object'}
                if(-not [Text.Encoding]::ASCII.GetString($probeBytes).Contains('_wassert')){throw 'Assertion control was compiled out'}
                for($section=0;$section -lt [BitConverter]::ToUInt16($probeBytes,2);$section++) {
                    $at=20+40*$section
                    $name=[Text.Encoding]::ASCII.GetString($probeBytes,$at,8).TrimEnd([char]0)
                    if($name -notin @('.data','.rdata')){continue}
                    $size=[BitConverter]::ToUInt32($probeBytes,$at+16)
                    $offset=[BitConverter]::ToUInt32($probeBytes,$at+20)
                    if($size -eq 0 -or $offset -eq 0){continue}
                    $contents=[byte[]]::new($size)
                    [Array]::Copy($probeBytes,$offset,$contents,0,$size)
                    try {[WgcCoffPackage]::NoProducerPaths($contents,[string[]]@($WorkDirectory))}
                    catch {if($_.Exception.Message -notmatch 'WGC_PACKAGE:'){throw};$hasProducerPath=$true}
                }
                # Inspect runtime data independently of the compiler's
                # minimal object-name debug record, even without /Zi.
                if($hasProducerPath -ne $fullPaths){throw 'Compiler source-path control did not match /FC setting'}
                $passed++;Write-Output "PASS assert-source-$configuration-$fullPaths"
            }
        } finally {Pop-Location}
        $null=Invoke-Check "install-$configuration" $environment.tools.cmake @('--install',$build,'--prefix',$prefix)
        $directives=Invoke-Check "directives-$configuration" $environment.tools.dumpbin @('/nologo','/directives',(Join-Path $prefix 'lib/wireguard-client.lib'))
        Assert-Package $prefix $configuration $directives
        $passed++;Write-Output "PASS inventory-$configuration"
        foreach($control in @('checksum','notice','credential','version','producer-path','mixed-crt','source','archive-path','archive-temp')) {
            $expectedFailure=@{checksum='checksum mismatch';notice='missing redistribution material';
                credential='invalid or forbidden installed path';version='stale version or CRT metadata';
                'producer-path'='producer path leaked';'mixed-crt'='mixed CRT directives';source='source bytes mismatch';
                'archive-path'='producer path in archive';'archive-temp'='personal or temporary path in archive'}[$control]
            $target=Join-Path $prefix 'share/wireguard-client/build-info.txt'
            if($control -eq 'notice'){$target=Join-Path $prefix 'share/wireguard-client/licenses/noisetun.NOTICE'}
            if($control -eq 'producer-path'){$target=Join-Path $prefix 'lib/cmake/WireGuardClient/WireGuardClientConfig.cmake'}
            if($control -eq 'mixed-crt'){$target=$directives}
            if($control -eq 'source'){$target=Join-Path $prefix 'source/include/wireguard_client.h'}
            if($control -in @('archive-path','archive-temp')){$target=Join-Path $prefix 'lib/wireguard-client.lib'}
            $bytes=[IO.File]::ReadAllBytes($target)
            $hashManifest=Join-Path $prefix 'share/wireguard-client/SHA256SUMS'
            $hashBytes=[IO.File]::ReadAllBytes($hashManifest)
            $credential=Join-Path $prefix '.env'
            try {
                switch($control) {
                    checksum {[IO.File]::AppendAllText($target,'corrupt')}
                    notice {Remove-Item -LiteralPath $target}
                    credential {[IO.File]::WriteAllText($credential,'synthetic-control')}
                    version {[IO.File]::WriteAllText($target,([Text.Encoding]::UTF8.GetString($bytes).Replace("SDK version: $version (",'SDK version: stale (')))}
                    producer-path {[IO.File]::AppendAllText($target,"`n# $root")}
                    mixed-crt {[IO.File]::AppendAllText($target,' /DEFAULTLIB:MSVCRT')}
                    source {[IO.File]::AppendAllText($target,"`n/* stale source */")}
                    archive-path {[IO.File]::AppendAllText($target,$root.Replace('\','/'))}
                    archive-temp {[IO.File]::AppendAllText($target,'D:/Users/Unconfigured/AppData/Local/Temp/lnk-controlled.tmp')}
                }
                # Semantic controls receive fresh checksums so their rejection
                # proves the inventory/metadata rule, not just hash detection.
                if($control -notin @('checksum','mixed-crt')) {
                    $lines=@(Get-ChildItem -LiteralPath $prefix -File -Force -Recurse |
                        Where-Object FullName -CNE $hashManifest | ForEach-Object {
                            $relative=[IO.Path]::GetRelativePath($prefix,$_.FullName).Replace('\','/')
                            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(),$relative
                        } | Sort-Object)
                    [IO.File]::WriteAllLines($hashManifest,$lines)
                }
                $rejected=$false
                try {Assert-Package $prefix $configuration $directives} catch {
                    if($_.Exception.Message -notlike "WGC_SDK_CHECK: $expectedFailure*"){throw};$rejected=$true
                }
                if(-not $rejected){throw "Package accepted $control control"}
                $passed++;Write-Output "PASS reject-$configuration-$control"
            } finally {
                [IO.File]::WriteAllBytes($target,$bytes)
                [IO.File]::WriteAllBytes($hashManifest,$hashBytes)
                if(Test-Path -LiteralPath $credential){Remove-Item -LiteralPath $credential -Force}
            }
        }
        Assert-Package $prefix $configuration $directives
        Copy-Item -LiteralPath (Join-Path $build 'wireguard-client.lib.package-audit.json') -Destination (Join-Path $WorkDirectory "package-audit-$configuration.json")
        $binaryEvidence=[Collections.Generic.List[object]]::new()
        foreach($language in @('c','cpp')) {
            $standard=if($language -eq 'c'){'c17'}else{'c++20'}
            $crt=if($configuration -eq 'Debug'){'/MTd'}else{'/MT'}
            $object=Join-Path $WorkDirectory "smoke-$configuration-$language.obj"
            $binary=Join-Path $WorkDirectory "smoke-$configuration-$language.exe"
            $map=Join-Path $WorkDirectory "smoke-$configuration-$language.map"
            $null=Invoke-Check "smoke-compile-$configuration-$language" $environment.tools.cl @('/nologo',"/std:$standard",
                $crt,'/c',"/I$(Join-Path $prefix 'include')",(Join-Path $root "tests/api/header.$language"),"/Fo$object")
            $null=Invoke-Check "smoke-link-$configuration-$language" $environment.tools.cl @('/nologo',$crt,$object,
                (Join-Path $prefix 'lib/wireguard-client.lib'),'ws2_32.lib','synchronization.lib','advapi32.lib','uuid.lib',
                "/Fe$binary",'/link',"/MAP:$map")
            $null=Invoke-Check "smoke-run-$configuration-$language" $binary @()
            $binaryEvidence.Add([pscustomobject]@{language=$standard;binary=$binary;
                sha256=(Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash;map=$map;
                mapSha256=(Get-FileHash -LiteralPath $map -Algorithm SHA256).Hash})
            $passed++;Write-Output "PASS package-link-$configuration-$language"
        }
        $binaryEvidence | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory "package-binaries-$configuration.json")
        if($configuration -eq 'Release') {
            $zip=Join-Path $WorkDirectory "libwireguard-client-$version-windows-x64.zip"
            Compress-Archive -Path (Join-Path $prefix '*') -DestinationPath $zip
            $extracted=Join-Path $WorkDirectory 'Release zip verification'
            Expand-Archive -LiteralPath $zip -DestinationPath $extracted
            Assert-Package $extracted $configuration $directives
            $passed++;Write-Output 'PASS release-zip'
            [pscustomobject]@{path=$zip;bytes=(Get-Item $zip).Length;sha256=(Get-FileHash $zip -Algorithm SHA256).Hash} |
                ConvertTo-Json | Set-Content (Join-Path $WorkDirectory 'package.json')
        }
    }
    Write-Output "RESULT executed=$passed passed=$passed failed=0 skipped=0"
} finally {
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
