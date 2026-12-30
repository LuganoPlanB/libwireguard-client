# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$InputDirectory,
      [Parameter(Mandatory)][string]$GoProxyDirectory,
      [switch]$ControlsOnly,
      [switch]$RequireQualification)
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
. (Join-Path $PSScriptRoot 'egress/Providers.ps1')
Assert-OwnedEtwProviders (Join-Path $WorkDirectory 'providers.json')
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher=if($null -eq $cache){''}else{$cache.Source}
$checks=[Collections.Generic.List[object]]::new()
$previous=@{}
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED',
    'WGC_OWNED_EGRESS','WGC_OWNED_EGRESS_REPORTS','WGC_SDK_DATA','WGC_SDK_CPP','WGC_SDK_C17')) {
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
function Assert-TestIdentities([string]$Log,[string]$Parent,[string[]]$Cases) {
    $events=@(Get-Content $Log | ForEach-Object {$_ | ConvertFrom-Json})
    $passed=@($events | Where-Object { $_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test' })
    if($passed.Count -ne ($Cases.Count+1) -or @($events | Where-Object {$_.Action -eq 'fail' -or $_.Action -eq 'skip'}).Count -ne 0) {
        throw "Missing/failed/skipped $Parent identities"
    }
    foreach($name in @($Parent)+@($Cases | ForEach-Object {"$Parent/$_"})) {
        if(@($passed | Where-Object Test -eq $name).Count -ne 1){throw "Missing exact case $name"}
    }
}
$gaps=@('Complete per-send destination and kernel packet/drop coverage unavailable.',
    'Owned synthetic resolver IPC does not establish Windows shared DNS service attribution; caller resolver positive control unverified; no host resolver network requests run.',
    'Independent ETW socket lifecycle/connect observations cannot establish per-send destination or complete kernel packet/drop coverage; alternate-send control demonstrates this limitation.')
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
    foreach($configuration in @('Debug','Release')) {
        $controls=Join-Path $WorkDirectory "controls-$configuration"
        $null=Invoke-Check "controls-configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'egress'),'-B',$controls,'-G','Ninja',
            "-DCMAKE_BUILD_TYPE=$configuration",'-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',"-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
        $null=Invoke-Check "controls-build-$configuration" $environment.tools.cmake @('--build',$controls,'--verbose')
        $commands=@(Get-Content (Join-Path $controls 'compile_commands.json') -Raw | ConvertFrom-Json)
        $crt=if($configuration -eq 'Debug'){'MTd'}else{'MT'}
        if($commands.Count -ne 2){throw 'Expected both native control translation units'}
        foreach($command in $commands) {
            $tokens=[regex]::Matches($command.command,'(?:^|\s)[/-](MTd?|MDd?)(?=\s|$)')
            if($tokens.Count -ne 1 -or $tokens[0].Groups[1].Value -cne $crt -or $command.command -notmatch '[/-]std:c\+\+20(?:\s|$)') {
                throw 'Native control language/static CRT mismatch'
            }
        }
        $env:WGC_OWNED_EGRESS=Join-Path $controls 'owned_egress.exe'
        $env:WGC_OWNED_EGRESS_REPORTS=Join-Path $WorkDirectory "receipts-$configuration"
        $log=Invoke-Check "controls-$configuration" $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestOwnedEgressETWProbe$','.')
        $cases=@(foreach($family in @('4','6')){foreach($mode in @('tcp','udp','dns','child','delegate','refused')){"$mode-v$family"}})
        Assert-TestIdentities $log 'TestOwnedEgressETWProbe' $cases
        $hash=(Get-FileHash $env:WGC_OWNED_EGRESS -Algorithm SHA256).Hash.ToLowerInvariant()
        if((Get-Content $log -Raw) -notmatch "RESULT owned-etw-probe-binary sha256=$hash"){throw 'Executed control hash mismatch'}
        foreach($report in Get-ChildItem $env:WGC_OWNED_EGRESS_REPORTS -Filter '*.json') {
            $evidence=Get-Content $report.FullName -Raw | ConvertFrom-Json
            if($evidence.Evidence.Qualification -ne $false -or -not $evidence.Evidence.Complete -or $evidence.RejectedMutations -lt 5){throw 'Control evidence/qualification boundary mismatch'}
        }
        if(@(Get-ChildItem $env:WGC_OWNED_EGRESS_REPORTS -Filter '*.json').Count -ne 12){throw 'Expected twelve native control reports'}
        $alternate=Invoke-Check "alternate-send-$configuration" $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestETWAlternateSendGap$','.')
        Assert-TestIdentities $alternate 'TestETWAlternateSendGap' @('v4','v6')
        if(-not $ControlsOnly) {
            $sdk=Join-Path $WorkDirectory "sdk-$configuration";$consumer=Join-Path $WorkDirectory "protected-$configuration"
            $null=Invoke-Check "sdk-configure-$configuration" $environment.tools.cmake @('-S',$root,'-B',$sdk,'-G','Ninja',
                "-DCMAKE_BUILD_TYPE=$configuration",'-DBUILD_TESTING=OFF',"-DWGC_INPUT_DIR=$InputDirectory",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "sdk-build-$configuration" $environment.tools.cmake @('--build',$sdk,'--target','wgc_client_archive','--verbose')
            $archive=Join-Path $sdk 'wireguard-client.lib'
            $null=Invoke-Check "protected-configure-$configuration" $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'data'),'-B',$consumer,'-G','Ninja',
                "-DCMAKE_BUILD_TYPE=$configuration","-DWGC_DATA_ARCHIVE=$archive",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher","-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
            $null=Invoke-Check "protected-build-$configuration" $environment.tools.cmake @('--build',$consumer,'--verbose')
            $env:WGC_SDK_DATA=Join-Path $consumer 'sdk_data.exe';$env:WGC_SDK_CPP=Join-Path $consumer 'sdk_cpp.exe';$env:WGC_SDK_C17=Join-Path $consumer 'sdk_c17.exe'
            foreach($path in @($env:WGC_SDK_DATA,$env:WGC_SDK_CPP,$env:WGC_SDK_C17)) {
                $destination=Join-Path $controls ([IO.Path]::GetFileName($path));Copy-Item $path $destination
                if((Get-FileHash $path -Algorithm SHA256).Hash -cne (Get-FileHash $destination -Algorithm SHA256).Hash){throw 'Just-built sibling copy mismatch'}
            }
            $protected=Invoke-Check "protected-$configuration" $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestProtectedEgressETW$','.')
            $protectedCases=@(foreach($inline in @('1','0')){foreach($family in @('4','6')){
                foreach($scenario in @('success','denied','failed-dns','no-resolver','timeout','peer-failure','cancel','outer6')){"$scenario-v$family-inline$inline"}
            };"c17-v4-inline$inline"})
            Assert-TestIdentities $protected 'TestProtectedEgressETW' $protectedCases
            foreach($path in @($env:WGC_SDK_DATA,$env:WGC_SDK_CPP,$env:WGC_SDK_C17)) {
                $hash=(Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()
                if((Get-Content $protected -Raw) -notmatch "RESULT protected-image name=$([IO.Path]::GetFileName($path)) sha256=$hash"){throw 'Protected executed binary identity mismatch'}
            }
        }
    }
    [pscustomobject]@{controlsComplete=$true;controlsIdentities=26;alternateSendIdentities=6;protectedSocketObservationComplete=(-not $ControlsOnly);protectedIdentities=$(if($ControlsOnly){0}else{70});
        qualification=$false;status='unavailable';gaps=$gaps;rawPacketsOrPayloadsRetained=$false;
        socketPayloadFieldsRead=$true;perSendDestinationCoverage=$false;callerResolverPositiveControl=$false;hostResolverRequestsRun=$false;observedAt=[DateTime]::UtcNow.ToString('o')} |
        ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDirectory 'qualification.json')
    Write-Output "RESULT owned-egress configurations=2 controls-identities=26 alternate-identities=6 protected-observed=$(-not $ControlsOnly) failed=0 skipped=0 full-qualification=unavailable"
    if($RequireQualification){throw 'Full Windows egress qualification unavailable: independent OS network/resolver coverage is missing'}
} finally {
    Pop-Location
    foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
