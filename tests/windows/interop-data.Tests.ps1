# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$InputDirectory,
      [Parameter(Mandatory)][string]$GoProxyDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$environment=Initialize-WgcWindowsEnvironment
$go=(Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$proxy=(Resolve-Path $GoProxyDirectory -ErrorAction Stop).Path
$null=New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$checks=[Collections.Generic.List[object]]::new()
$previous=@{}
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED','WGC_SDK_DATA','WGC_SDK_CPP','WGC_SDK_C17')) {
    $previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')
}
function Invoke-Check([string]$Label,[string]$Program,[string[]]$Arguments) {
    $log=Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path
        exit=$code;observedAt=[DateTime]::UtcNow.ToString('o');log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash})
    if($code -ne 0){throw "Command failed: $Label (exit $code); see $log"}
    return $log
}
$caseNames=@('v4-over-v4','v4-over-v6','v6-over-v4','v6-over-v6','v6-only-over-v4','v6-only-over-v6',
    'v4-min-over-v4','v4-min-over-v6','v6-min-over-v4','v6-min-over-v6','aligned-v4','aligned-v6',
    'dns-v4-resolver','dns-v6-resolver','datagrams-v4','datagrams-v6','pressure-v4','pressure-v6',
    'interrupt-v4','interrupt-v6','padding-blackhole','v4-blackhole','portable-cpp','portable-c17',
    'cpp-no-resolver','cpp-redirect-denied','cpp-wrong-key','c17-wrong-key')
Push-Location (Join-Path $root 'tests/interop')
try {
    $env:GOPROXY=([uri]$proxy).AbsoluteUri
    $env:GOSUMDB='off';$env:GOTOOLCHAIN='local';$env:CGO_ENABLED='0'
    $env:GOMODCACHE=Join-Path $WorkDirectory 'gomod'
    $env:GOCACHE=Join-Path $WorkDirectory 'gocache'
    $version=Invoke-Check version $go @('version')
    if((Get-Content $version -Raw) -notmatch 'windows/amd64'){throw 'Native Windows amd64 Go required'}
    $null=Invoke-Check download $go @('mod','download')
    $verify=Invoke-Check verify $go @('mod','verify')
    if((Get-Content $verify -Raw) -notmatch 'all modules verified'){throw 'Pinned module verification missing'}
    $lab=Join-Path $WorkDirectory 'lab.exe'
    $null=Invoke-Check lab-build $go @('build','-mod=readonly','-trimpath','-o',$lab,'.')
    foreach($configuration in @('Debug','Release')) {
        $sdk=Join-Path $WorkDirectory "sdk-$configuration"
        $consumer=Join-Path $WorkDirectory "consumers-$configuration"
        $null=Invoke-Check "sdk-configure-$configuration" $environment.tools.cmake @('-S',$root,'-B',$sdk,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",
            "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $null=Invoke-Check "sdk-build-$configuration" $environment.tools.cmake @('--build',$sdk,'--target','wgc_client_archive','--verbose')
        $archive=Join-Path $sdk 'wireguard-client.lib'
        $null=Invoke-Check "consumer-configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'data'),'-B',$consumer,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',"-DWGC_DATA_ARCHIVE=$archive",
            "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $null=Invoke-Check "consumer-build-$configuration" $environment.tools.cmake @('--build',$consumer,'--verbose')
        $commands=@(Get-Content (Join-Path $consumer 'compile_commands.json') -Raw | ConvertFrom-Json)
        if($commands.Count -ne 4){throw 'Expected all four consumer translation units'}
        foreach($command in $commands) {
            $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
            $runtimeTokens=[regex]::Matches($command.command,'(?:^|\s)[/-](MTd?|MDd?)(?=\s|$)')
            if($runtimeTokens.Count -ne 1 -or $runtimeTokens[0].Groups[1].Value -cne $crt) {
                throw 'Consumer static CRT mismatch'
            }
            $standard=if($command.file.EndsWith('.c')){'c17'}else{'c++20'}
            $languageTokens=[regex]::Matches($command.command,'(?:^|\s)[/-]std:([^\s]+)(?=\s|$)')
            if($languageTokens.Count -ne 1 -or $languageTokens[0].Groups[1].Value -cne $standard){throw 'Consumer language mode mismatch'}
        }
        $env:WGC_SDK_DATA=Join-Path $consumer 'sdk_data.exe'
        $env:WGC_SDK_CPP=Join-Path $consumer 'sdk_cpp.exe'
        $env:WGC_SDK_C17=Join-Path $consumer 'sdk_c17.exe'
        $log=Invoke-Check "data-$configuration" $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestSDKData$','.')
        $events=@(Get-Content $log | ForEach-Object {$_ | ConvertFrom-Json})
        $passed=@($events | Where-Object { $_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test' })
        if($passed.Count -ne 57 -or @($events | Where-Object {$_.Action -eq 'fail' -or $_.Action -eq 'skip'}).Count -ne 0) {
            throw 'Expected all 57 SDK data test identities without skips'
        }
        foreach($inline in @('1','0')) {
            foreach($case in $caseNames) {
                if(@($passed | Where-Object Test -eq "TestSDKData/$case-inline$inline").Count -ne 1){throw "Missing SDK data case $case inline=$inline"}
            }
        }
        $artifacts=@($archive,$lab,$env:WGC_SDK_DATA,$env:WGC_SDK_CPP,$env:WGC_SDK_C17)
        @($artifacts | ForEach-Object {
            [pscustomobject]@{path=$_;bytes=(Get-Item $_).Length;sha256=(Get-FileHash $_ -Algorithm SHA256).Hash}
        }) | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory "artifacts-$configuration.json")
        $text=Get-Content $log -Raw
        foreach($binary in @($env:WGC_SDK_DATA,$env:WGC_SDK_CPP,$env:WGC_SDK_C17)) {
            $hash=(Get-FileHash $binary -Algorithm SHA256).Hash.ToLowerInvariant()
            if($text -notmatch "sha256=$hash"){throw 'Executed consumer hash missing from test evidence'}
        }
        $labHash=(Get-FileHash $lab -Algorithm SHA256).Hash.ToLowerInvariant()
        if($text -notmatch "RESULT peer-binary sha256=$labHash"){throw 'Executed reference peer hash mismatch'}
    }
    Write-Output 'RESULT sdk-data configurations=2 identities=114 failed=0 skipped=0 optional-TLS=not-run'
} finally {
    Pop-Location
    foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
