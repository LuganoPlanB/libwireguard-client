# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$GoProxyDirectory)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
if(-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Native Windows x64 is required'
}
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned scratch directory'
}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$go=(Get-Command go.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$proxy=(Resolve-Path $GoProxyDirectory -ErrorAction Stop).Path
$null=New-Item -ItemType Directory -Path $WorkDirectory
$checks=[Collections.Generic.List[object]]::new()
$previous=@{}
foreach($name in @('GOPROXY','GOSUMDB','GOTOOLCHAIN','GOMODCACHE','GOCACHE','CGO_ENABLED')) {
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
    $env:GOSUMDB='off'
    $env:GOTOOLCHAIN='local'
    $env:GOMODCACHE=Join-Path $WorkDirectory 'gomod'
    $env:GOCACHE=Join-Path $WorkDirectory 'gocache'
    $env:CGO_ENABLED='0'
    $version=Invoke-Check version $go @('version')
    if((Get-Content $version -Raw) -notmatch 'go1\.(2[3-9]|[3-9][0-9])\.[0-9]+ windows/amd64') {
        throw 'Expected native Windows amd64 Go 1.23.1 or later'
    }
    $null=Invoke-Check download $go @('mod','download')
    $verify=Invoke-Check verify $go @('mod','verify')
    if((Get-Content $verify -Raw) -notmatch 'all modules verified'){throw 'Pinned module verification missing'}
    $lab=Join-Path $WorkDirectory 'lab.exe'
    $null=Invoke-Check build $go @('build','-mod=readonly','-trimpath','-o',$lab,'.')
    $test=Invoke-Check go-tests $go @('test','-mod=readonly','-count=1','-json','./...')
    $events=@(Get-Content $test | ForEach-Object {$_ | ConvertFrom-Json})
    $passed=@($events | Where-Object { $_.Action -eq 'pass' -and $_.PSObject.Properties.Name -contains 'Test' })
    $failed=@($events | Where-Object { $_.Action -eq 'fail' -or $_.Action -eq 'skip' })
    $peerCases=@('good-1','good-fixed-port','good-advertised-port','good-psk','wrong-key','psk-mismatch','parent-eof','forced-exit',
        'silent-peer','early-exit','malformed-pipe-inputs','broken-provisioning')
    if($passed.Count -ne 23 -or $failed.Count -ne 0){throw 'Expected all 23 named Go test identities without skips'}
    foreach($case in $peerCases) {
        if(@($passed | Where-Object Test -eq "TestPipePeerLifetime/$case").Count -ne 1) {
            throw "Missing native independent-peer case: $case"
        }
    }
    $binaryHash=(Get-FileHash $lab -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Get-Content $test -Raw) -notmatch "RESULT peer-binary sha256=$binaryHash") {
        throw 'Tested binary hash does not match the retained current-source peer'
    }
    [pscustomobject]@{path=$lab;bytes=(Get-Item $lab).Length;sha256=(Get-FileHash $lab -Algorithm SHA256).Hash;
        goModSHA256=(Get-FileHash 'go.mod' -Algorithm SHA256).Hash;goSumSHA256=(Get-FileHash 'go.sum' -Algorithm SHA256).Hash;
        goTests=$passed.Test;peerChecks=$peerCases} | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
    Write-Output 'RESULT independent-peer go-identities=23 peer-checks=12 failed=0 skipped=0'
} finally {
    Pop-Location
    foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
    $checks | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
