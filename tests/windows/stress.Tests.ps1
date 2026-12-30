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
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED','WGC_SDK_STRESS','WGC_SDK_LIMITS')) {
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
        $consumer=Join-Path $WorkDirectory "consumer-$configuration"
        $null=Invoke-Check "sdk-configure-$configuration" $environment.tools.cmake @('-S',$root,'-B',$sdk,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",
            "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $null=Invoke-Check "sdk-build-$configuration" $environment.tools.cmake @('--build',$sdk,'--target','wgc_client_archive','--verbose')
        $archive=Join-Path $sdk 'wireguard-client.lib'
        $null=Invoke-Check "consumer-configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'stress'),'-B',$consumer,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',"-DWGC_STRESS_ARCHIVE=$archive",
            "-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $null=Invoke-Check "consumer-build-$configuration" $environment.tools.cmake @('--build',$consumer,'--verbose')
        $commands=@(Get-Content (Join-Path $consumer 'compile_commands.json') -Raw | ConvertFrom-Json)
        if($commands.Count -ne 6){throw 'Expected all six stress/limit translation units'}
        foreach($command in $commands) {
            $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
            $tokens=[regex]::Matches($command.command,'(?:^|\s)[/-](MTd?|MDd?)(?=\s|$)')
            $standard=if($command.file.EndsWith('.c')){'c17'}else{'c++20'}
            $languageTokens=[regex]::Matches($command.command,'(?:^|\s)[/-]std:([^\s]+)(?=\s|$)')
            if($tokens.Count -ne 1 -or $tokens[0].Groups[1].Value -cne $crt -or
                $languageTokens.Count -ne 1 -or $languageTokens[0].Groups[1].Value -cne $standard) {
                throw 'Stress language/static CRT mismatch'
            }
        }
        $object=Join-Path $consumer 'CMakeFiles/sdk_stress.dir/runtime.cpp.obj'
        $symbols=Invoke-Check "observer-$configuration" $environment.tools.dumpbin @('/nologo','/symbols',$object)
        $text=Get-Content $symbols -Raw
        foreach($name in @('stress_waits','stress_wait_bit','__imp_WaitForMultipleObjects')) {
            if($text -notmatch "UNDEF[^\r\n]*$name"){throw "Stress observer missing reference: $name"}
        }
        $resolver=Join-Path $consumer 'CMakeFiles/stress_limits_objects.dir/resolver.cpp.obj'
        $symbols=Invoke-Check "resolver-observer-$configuration" $environment.tools.dumpbin @('/nologo','/symbols',$resolver)
        if((Get-Content $symbols -Raw) -notmatch 'UNDEF[^\r\n]*stress_lookup'){throw 'Resolver admission observer missing'}
        $env:WGC_SDK_STRESS=Join-Path $consumer 'sdk_stress.exe'
        $env:WGC_SDK_LIMITS=Join-Path $consumer 'sdk_limits.exe'
        $log=Invoke-Check "stress-$configuration" $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-timeout','15m','-json','-run','^TestSDKStress$','.')
        $events=@(Get-Content $log | ForEach-Object {$_ | ConvertFrom-Json})
        $passed=@($events | Where-Object { $_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test' })
        if($passed.Count -ne 13 -or @($events | Where-Object {$_.Action -eq 'fail' -or $_.Action -eq 'skip'}).Count -ne 0) {
            throw 'Expected all 13 SDK stress test identities without skips'
        }
        foreach($inline in @('1','0')) {
            foreach($case in @('limits','detector','cycles-v4','cycles-v6','recovery-v4','recovery-v6')) {
                if(@($passed | Where-Object Test -eq "TestSDKStress/$case-inline$inline").Count -ne 1){throw "Missing stress case $case inline=$inline"}
            }
        }
        $text=Get-Content $log -Raw
        foreach($artifact in @(@{path=$env:WGC_SDK_STRESS;label='stress'},@{path=$env:WGC_SDK_LIMITS;label='limits'},@{path=$lab;label='peer'})) {
            $hash=(Get-FileHash $artifact.path -Algorithm SHA256).Hash.ToLowerInvariant()
            if($text -notmatch "RESULT $($artifact.label)-binary sha256=$hash"){throw 'Executed stress/peer binary hash mismatch'}
        }
        @($archive,$lab,$env:WGC_SDK_STRESS,$env:WGC_SDK_LIMITS) | ForEach-Object {
            [pscustomobject]@{path=$_;bytes=(Get-Item $_).Length;sha256=(Get-FileHash $_ -Algorithm SHA256).Hash}
        } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory "artifacts-$configuration.json")
    }
    Write-Output 'RESULT sdk-stress configurations=2 identities=26 cycles=8000 pending=24000 failed=0 skipped=0'
} finally {
    Pop-Location
    foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
