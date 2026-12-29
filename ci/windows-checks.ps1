# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
Runs hosted Windows contract, local peer and relocated SDK checks.
.DESCRIPTION
Use a new absolute scratch directory beside a transferred source tree without
.git. Inputs and the Go file proxy are separate verified artifacts. This entry
point installs nothing and requires the pinned dependency's VS 2026 toolset.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$InputDirectory,
      [Parameter(Mandatory)][string]$GoProxyDirectory,
      [Parameter(Mandatory)][string]$SourceManifest,
      [Parameter(Mandatory)][string]$Candidate,
      [Parameter(Mandatory)][string]$Version)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if($Candidate -cnotmatch '^[0-9a-f]{40}$' -or $Version -cnotmatch '^\d+\.\d+\.\d+$') {
    throw 'WGC_CI: candidate must be a full Git SHA and version numeric major.minor.patch'
}
if(-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory) -or
    (Split-Path $root -Parent) -ine (Split-Path $WorkDirectory -Parent) -or
    (Test-Path -LiteralPath (Join-Path $root '.git'))) {
    throw 'WGC_CI: use new absolute scratch beside a transferred source tree without .git'
}
$relocated="$WorkDirectory-relocated"
if(Test-Path -LiteralPath $relocated){throw 'WGC_CI: relocated scratch already exists'}
$paths=@(Get-Content -LiteralPath $SourceManifest | Where-Object {$_})
if(-not $paths.Count -or @($paths | Sort-Object -Unique).Count -ne $paths.Count) {
    throw 'WGC_CI: source manifest must be nonempty and unique'
}
$sources=@(foreach($relative in $paths) {
    if([IO.Path]::IsPathRooted($relative) -or $relative -match '[\\:;]|(^|/)(\.?\.?|\.git|\.gestalt|inputs|build)(/|$)') {
        throw 'WGC_CI: unsafe source manifest path'
    }
    $path=Join-Path $root $relative
    $item=Get-Item -LiteralPath $path -Force
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'WGC_CI: source manifest must contain regular files'
    }
    [pscustomobject]@{path=$relative;bytes=$item.Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
})
$inputs=@(foreach($dependency in (Get-Content (Join-Path $root 'deps.lock') -Raw | ConvertFrom-Json).dependencies) {
    $path=Join-Path $InputDirectory $dependency.archive
    if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $dependency.sha256) {
        throw "WGC_CI: input checksum mismatch: $($dependency.archive)"
    }
    [pscustomobject]@{path=$dependency.archive;sha256=$dependency.sha256}
})
$null=Resolve-Path -LiteralPath $GoProxyDirectory
Import-Module (Join-Path $PSScriptRoot 'windows/Environment.psm1') -Force
$environment=Initialize-WgcWindowsEnvironment
if([version]$environment.versions.cl -lt [version]'19.50') {
    throw 'WGC_CI: VS 2026 v145 tools required by the pinned static sodium project'
}
$null=New-Item -ItemType Directory -Path $WorkDirectory
$checks=[Collections.Generic.List[object]]::new()
$shell=Join-Path $PSHOME $(if($IsWindows){'pwsh.exe'}else{'pwsh'})
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
[pscustomobject]@{candidate=$Candidate;version=$Version;sources=$sources;inputs=$inputs;
    sourceManifestSha256=(Get-FileHash -LiteralPath $SourceManifest -Algorithm SHA256).Hash;
    observedAt=[DateTime]::UtcNow.ToString('o');coverage='Hosted functional checks; Yoga resource and ETW observations remain separate'} |
    ConvertTo-Json -Depth 6 | Set-Content (Join-Path $WorkDirectory 'candidate.json')
function Invoke-Suite([string]$Name,[string[]]$Arguments,[string]$Expected) {
    $log=Join-Path $WorkDirectory "$Name.log"
    & $shell -NoLogo -NoProfile -NonInteractive @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{name=$Name;arguments=$Arguments;exit=$code;log=$log;
        sha256=(Get-FileHash -LiteralPath $log -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')})
    if($code -ne 0){throw "WGC_CI: $Name failed (exit $code); see $log"}
    # A substring match can accept inconsistent counts or a success prefix
    # followed by skipped/failure tokens. Each child owns exactly one complete
    # RESULT row; reject duplicates and contradictory extra rows as well.
    $results=@(Get-Content -LiteralPath $log | Where-Object {$_ -cmatch '\bRESULT\b'})
    if($results.Count -ne 1 -or $results[0] -cne $Expected) {
        throw "WGC_CI: invalid executed result for $Name; expected one exact complete RESULT row; see $log"
    }
}
try {
    Invoke-Suite environment @('-File',(Join-Path $root 'tests/windows/environment.Tests.ps1'),'-Native') 'RESULT executed=29 passed=29 failed=0 skipped=0'
    Invoke-Suite contract @('-File',(Join-Path $root 'tests/windows/client-contract.Tests.ps1'),
        '-WorkDirectory',(Join-Path $WorkDirectory 'contract'),'-InputDirectory',$InputDirectory) 'RESULT configurations=2 executed=182 passed=182 failed=0 skipped=0 progress-repetitions=20'
    Invoke-Suite peer @('-File',(Join-Path $root 'tests/windows/interop-peer.Tests.ps1'),
        '-WorkDirectory',(Join-Path $WorkDirectory 'peer'),'-GoProxyDirectory',$GoProxyDirectory) 'RESULT independent-peer go-identities=23 peer-checks=12 failed=0 skipped=0'
    Invoke-Suite data @('-File',(Join-Path $root 'tests/windows/interop-data.Tests.ps1'),
        '-WorkDirectory',(Join-Path $WorkDirectory 'data'),'-InputDirectory',$InputDirectory,
        '-GoProxyDirectory',$GoProxyDirectory) 'RESULT sdk-data configurations=2 identities=114 failed=0 skipped=0 optional-TLS=not-run'
    Invoke-Suite relocated @('-File',(Join-Path $root 'tests/windows/sdk-relocated.Tests.ps1'),
        '-WorkDirectory',$relocated,'-InputDirectory',$InputDirectory,'-GoProxyDirectory',$GoProxyDirectory,
        '-SourceManifest',$SourceManifest,'-Version',$Version) 'RESULT relocated-consumers consumers=4 peer_cases=8 passed=8 failed=0 skipped=0 controls=4 hidden=verified sdk_gate=86/86'
    $package=Get-Content -LiteralPath (Join-Path $relocated 'producer-sdk/package.json') -Raw | ConvertFrom-Json
    if((Get-FileHash -LiteralPath $package.path -Algorithm SHA256).Hash -ine $package.sha256){throw 'WGC_CI: qualified package changed'}
    $dist=Join-Path $WorkDirectory 'dist'
    $null=New-Item -ItemType Directory -Path $dist
    $name="libwireguard-client-$Version-windows-x64.zip"
    Copy-Item -LiteralPath $package.path -Destination (Join-Path $dist $name)
    if((Get-FileHash -LiteralPath (Join-Path $dist $name) -Algorithm SHA256).Hash -ine $package.sha256 -or
        (Get-Item -LiteralPath (Join-Path $dist $name)).Length -ne $package.bytes) {
        throw 'WGC_CI: qualified package copy mismatch'
    }
    [pscustomobject]@{candidate=$Candidate;version=$Version;archive=$name;bytes=$package.bytes;sha256=$package.sha256} |
        ConvertTo-Json | Set-Content (Join-Path $dist 'windows.json')
    Write-Output 'RESULT windows-ci suites=5 passed=5 failed=0 skipped=0'
} finally {
    $checks | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $WorkDirectory 'checks.json')
}
