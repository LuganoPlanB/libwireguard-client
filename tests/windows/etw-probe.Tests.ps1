# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$GoProxyDirectory,
      [ValidateSet('Debug','Release')][string]$Configuration='Debug')
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path $WorkDirectory)){throw 'Absolute new owned scratch required'}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$environment=Initialize-WgcWindowsEnvironment
$go=(Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$proxy=(Resolve-Path $GoProxyDirectory -ErrorAction Stop).Path
$null=New-Item -ItemType Directory -Path $WorkDirectory
. (Join-Path $PSScriptRoot 'egress/Providers.ps1')
Assert-OwnedEtwProviders (Join-Path $WorkDirectory 'providers.json')
$environment|ConvertTo-Json -Depth 5|Set-Content (Join-Path $WorkDirectory 'environment.json')
$checks=[Collections.Generic.List[object]]::new();$previous=@{}
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED','WGC_OWNED_EGRESS','WGC_OWNED_EGRESS_REPORTS')){$previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
function Check([string]$Label,[string]$Program,[string[]]$Arguments){
    $log=Join-Path $WorkDirectory "$Label.log";& $Program @Arguments > $log 2>&1;$code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path;exit=$code;log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')})
    if($code -ne 0){throw "Probe failed: $Label exit=$code; see $log"};return $log
}
Push-Location (Join-Path $root 'tests/interop')
try {
    $env:GOPROXY=([uri]$proxy).AbsoluteUri;$env:GOSUMDB='off';$env:GOTOOLCHAIN='local';$env:CGO_ENABLED='0'
    $env:GOMODCACHE=Join-Path $WorkDirectory 'gomod';$env:GOCACHE=Join-Path $WorkDirectory 'gocache'
    $version=Check version $go @('version');if((Get-Content $version -Raw) -notmatch 'windows/amd64'){throw 'Native Windows amd64 Go required'}
    $null=Check download $go @('mod','download');$verify=Check verify $go @('mod','verify')
    if((Get-Content $verify -Raw) -notmatch 'all modules verified'){throw 'Pinned module verification missing'}
    $cache=Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue|Select-Object -First 1
    $launcher=if($null -eq $cache){''}else{$cache.Source}
    $build=Join-Path $WorkDirectory 'native'
    $null=Check configure $environment.tools.cmake @('-S',(Join-Path $PSScriptRoot 'egress'),'-B',$build,'-G','Ninja',"-DCMAKE_BUILD_TYPE=$Configuration",'-DCMAKE_EXPORT_COMPILE_COMMANDS=ON',"-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher")
    $null=Check build $environment.tools.cmake @('--build',$build,'--verbose')
    $env:WGC_OWNED_EGRESS=Join-Path $build 'owned_egress.exe';$env:WGC_OWNED_EGRESS_REPORTS=Join-Path $WorkDirectory 'reports'
    $log=Check probe $go @('test','-tags','sdkinterop','-mod=readonly','-count=1','-json','-run','^TestOwnedEgressETWProbe$','.')
    $events=@(Get-Content $log|ForEach-Object {$_|ConvertFrom-Json})
    $passed=@($events|Where-Object {$_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test'})
    if($passed.Count -ne 13 -or @($events|Where-Object {$_.Action -eq 'fail' -or $_.Action -eq 'skip'}).Count){throw 'Expected all thirteen native control identities without skips'}
    foreach($family in @('4','6')){foreach($mode in @('tcp','udp','dns','child','delegate','refused')){if(@($passed|Where-Object Test -eq "TestOwnedEgressETWProbe/$mode-v$family").Count -ne 1){throw 'Missing exact native control case'}}}
    $hash=(Get-FileHash $env:WGC_OWNED_EGRESS -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Get-Content $log -Raw) -notmatch "RESULT owned-etw-probe-binary sha256=$hash"){throw 'Executed probe binary mismatch'}
    [pscustomobject]@{binary=$env:WGC_OWNED_EGRESS;sha256=$hash;configuration=$Configuration;nativeProbeComplete=$true;qualification=$false;
        providerPayloadValuesRead='create/connect/close fields only';AFDOrKernelProviderEnabled=$false;sharedServiceTraced=$false;hostDNSRequestsRun=$false;
        gaps=@('Per-send destination overrides and complete kernel packet coverage are not established.','Caller resolver positive control remains unverified.')}|
        ConvertTo-Json -Depth 5|Set-Content (Join-Path $WorkDirectory 'probe.json')
    Write-Output 'RESULT owned-etw-controls identities=13 failed=0 skipped=0 qualification=unavailable'
} finally {
    Pop-Location;foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    $checks|ConvertTo-Json -Depth 5|Set-Content (Join-Path $WorkDirectory 'checks.json')
}
