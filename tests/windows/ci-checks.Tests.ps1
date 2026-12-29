# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
# Orchestration fixtures only; these do not qualify a Windows compiler or SDK.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('wgc ci fixtures '+[guid]::NewGuid().ToString('N'))
$source=Join-Path $fixture 'source with spaces'
$shell=Join-Path $PSHOME $(if($IsWindows){'pwsh.exe'}else{'pwsh'})
$passed=0
try {
    $null=New-Item -ItemType Directory -Path (Join-Path $source 'ci/windows'),(Join-Path $source 'tests/windows'),
        (Join-Path $fixture 'inputs'),(Join-Path $fixture 'proxy')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../ci/windows-checks.ps1') -Destination (Join-Path $source 'ci/windows-checks.ps1')
    $environmentStub='function Initialize-WgcWindowsEnvironment { [pscustomobject]@{fixture=$true;versions=@{cl="19.52"}} }; Export-ModuleMember -Function Initialize-WgcWindowsEnvironment'
    Set-Content (Join-Path $source 'ci/windows/Environment.psm1') $environmentStub
    Set-Content (Join-Path $source 'deps.lock') '{"dependencies":[]}'
    Set-Content (Join-Path $fixture 'source-files.txt') 'deps.lock'
    $scripts=@{
        'environment.Tests.ps1'='RESULT executed=29 passed=29 failed=0 skipped=0'
        'client-contract.Tests.ps1'='RESULT configurations=2 executed=182 passed=182 failed=0 skipped=0 progress-repetitions=20'
        'interop-peer.Tests.ps1'='RESULT independent-peer go-identities=23 peer-checks=12 failed=0 skipped=0'
        'interop-data.Tests.ps1'='RESULT sdk-data configurations=2 identities=114 failed=0 skipped=0 optional-TLS=not-run'
    }
    foreach($name in $scripts.Keys){Set-Content (Join-Path $source "tests/windows/$name") "Write-Output '$($scripts[$name])'"}
    $relocationStub=@'
param($WorkDirectory,$Version)
$null=New-Item -ItemType Directory -Path (Join-Path $WorkDirectory 'producer-sdk')
$zip=Join-Path $WorkDirectory "libwireguard-client-$Version-windows-x64.zip"
Set-Content $zip 'synthetic package bytes'
[pscustomobject]@{path=$zip;bytes=(Get-Item $zip).Length;sha256=(Get-FileHash $zip -Algorithm SHA256).Hash} |
    ConvertTo-Json | Set-Content (Join-Path $WorkDirectory 'producer-sdk/package.json')
Write-Output 'RESULT relocated-consumers consumers=4 peer_cases=8 passed=8 failed=0 skipped=0 controls=4 hidden=verified sdk_gate=86/86'
'@
    $scripts['sdk-relocated.Tests.ps1']='RESULT relocated-consumers consumers=4 peer_cases=8 passed=8 failed=0 skipped=0 controls=4 hidden=verified sdk_gate=86/86'
    function Set-SuiteOutput([string]$Name,[string[]]$Lines) {
        $statements=@($Lines | ForEach-Object {"Write-Output '"+$_.Replace("'","''")+"'"}) -join "`n"
        if($Name -ceq 'sdk-relocated.Tests.ps1') {
            $statements=$relocationStub.Replace("Write-Output '$($scripts[$Name])'",$statements)
        }
        Set-Content (Join-Path $source "tests/windows/$Name") $statements
    }
    Set-SuiteOutput 'sdk-relocated.Tests.ps1' @($scripts['sdk-relocated.Tests.ps1'])
    function Invoke-Fixture([string]$Name,[string]$Expected,[bool]$Success=$false,[string]$Candidate=('a'*40)) {
        $work=Join-Path $fixture $Name
        $log=Join-Path $fixture "$Name.log"
        & $shell -NoProfile -NonInteractive -File (Join-Path $source 'ci/windows-checks.ps1') -WorkDirectory $work `
            -InputDirectory (Join-Path $fixture 'inputs') -GoProxyDirectory (Join-Path $fixture 'proxy') `
            -SourceManifest (Join-Path $fixture 'source-files.txt') -Version 0.1.0 -Candidate $Candidate > $log 2>&1
        if(($LASTEXITCODE -eq 0) -ne $Success -or (Get-Content $log -Raw) -notmatch $Expected){throw "Fixture $Name failed; see $log"}
        if($Success) {
            $metadata=Get-Content (Join-Path $work 'dist/windows.json') -Raw | ConvertFrom-Json
            if($metadata.candidate -cne $Candidate -or $metadata.version -cne '0.1.0' -or
                (Get-FileHash (Join-Path $work "dist/$($metadata.archive)") -Algorithm SHA256).Hash -cne $metadata.sha256) {
                throw 'Fixture archive identity mismatch'
            }
        } elseif(Test-Path (Join-Path $work 'dist')){throw 'Failed run exposed an archive'}
        $script:passed++
        Write-Output "PASS $Name"
    }
    Invoke-Fixture success 'RESULT windows-ci suites=5 passed=5 failed=0 skipped=0' $true
    $null=New-Item -ItemType Directory -Path (Join-Path $fixture 'existing-work')
    Invoke-Fixture existing-work 'use new absolute scratch'
    Invoke-Fixture bad-candidate 'candidate must be a full Git SHA' $false 'bad'
    Set-Content (Join-Path $source 'ci/windows/Environment.psm1') 'function Initialize-WgcWindowsEnvironment { throw "WGC_WINDOWS_TOOL: missing cl.exe" }; Export-ModuleMember -Function Initialize-WgcWindowsEnvironment'
    Invoke-Fixture missing-tool 'missing cl.exe'
    Set-Content (Join-Path $source 'ci/windows/Environment.psm1') $environmentStub.Replace('19.52','19.49')
    Invoke-Fixture old-compiler 'VS 2026 v145 tools required'
    Set-Content (Join-Path $source 'ci/windows/Environment.psm1') $environmentStub
    Set-Content (Join-Path $source 'tests/windows/client-contract.Tests.ps1') 'exit 9'
    Invoke-Fixture child-failure 'contract failed \(exit 9\)'
    Set-SuiteOutput 'client-contract.Tests.ps1' @($scripts['client-contract.Tests.ps1'])
    Set-SuiteOutput 'environment.Tests.ps1' @('RESULT executed=29 passed=1 failed=0 skipped=0')
    Invoke-Fixture environment-invalid-tally 'invalid executed result for environment'
    Set-SuiteOutput 'environment.Tests.ps1' @($scripts['environment.Tests.ps1'])
    foreach($name in @('environment.Tests.ps1','client-contract.Tests.ps1','interop-peer.Tests.ps1','interop-data.Tests.ps1','sdk-relocated.Tests.ps1')) {
        $valid=$scripts[$name]
        $invalid=@{
            incomplete=@($valid.Substring(0,$valid.LastIndexOf(' ')))
            inconsistent=@($valid -replace '(?<==)\d+','1')
            duplicate=@($valid,$valid)
            conflicting=@($valid,'RESULT failed=1 skipped=0')
            trailing_skip=@("$valid skipped=1")
            trailing_failure=@("$valid failed=1")
            prefixed=@("prefix $valid")
            missing=@('No tests executed')
        }
        foreach($kind in $invalid.Keys) {
            Set-SuiteOutput $name $invalid[$kind]
            Invoke-Fixture "$name-$kind" 'invalid executed result'
        }
        Set-SuiteOutput $name @($valid)
    }
    Set-Content (Join-Path $source 'tests/windows/sdk-relocated.Tests.ps1') ($relocationStub+"`nAdd-Content `$zip 'tampered'")
    Invoke-Fixture changed-archive 'qualified package changed'
    Set-Content (Join-Path $source 'deps.lock') '{"dependencies":[{"archive":"missing.tar","sha256":"bad"}]}'
    Invoke-Fixture missing-input 'missing.tar'
    Set-Content (Join-Path $fixture 'inputs/missing.tar') 'wrong bytes'
    Invoke-Fixture corrupt-input 'input checksum mismatch'
    Set-Content (Join-Path $source 'deps.lock') '{"dependencies":[]}'
    Set-Content (Join-Path $fixture 'source-files.txt') '../escape'
    Invoke-Fixture unsafe-manifest 'unsafe source manifest path'
    Write-Output "RESULT ci-orchestration executed=$passed passed=$passed failed=0 skipped=0"
} finally {
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force}
}
