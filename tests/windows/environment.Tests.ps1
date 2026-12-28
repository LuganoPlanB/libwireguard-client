# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

[CmdletBinding()]
param([switch] $Native)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
$passed = 0
$failed = 0
function Test-Case {
    param([string] $TestName, [scriptblock] $Body)
    try {
        & $Body
        $script:passed++
        Write-Output "PASS $TestName"
    } catch {
        $script:failed++
        Write-Output "FAIL ${TestName}: $($_.Exception.Message)"
    }
}
function Assert-Rejection {
    param([scriptblock] $Body, [string] $Diagnostic)
    try { & $Body } catch {
        if ($_.Exception.Message -like "*$Diagnostic*") { return }
        throw
    }
    throw "Expected rejection: $Diagnostic"
}
function Invoke-VersionProbe {
    param([string] $ToolName, [string] $ToolPath)
    & (Get-Module Environment) {
        param($ProbeName, $ProbePath)
        Get-WgcToolVersion $ProbeName $ProbePath
    } $ToolName $ToolPath
}

# These files model only the validator's input. They are never executed and do
# not qualify a Windows compiler or SDK. The same controls also run on Windows.
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wgc environment with spaces ' + [guid]::NewGuid().ToString('N'))
try {
    $values = @{
        VSCMD_ARG_HOST_ARCH = 'x64'; VSCMD_ARG_TGT_ARCH = 'x64'
        VCToolsInstallDir = (Join-Path $fixture 'VC Tools'); VCToolsVersion = '14.52.0'
        WindowsSdkDir = (Join-Path $fixture 'Windows SDK'); WindowsSDKVersion = '10.0.26100.0\'
    }
    $tools = @{}
    foreach ($name in @('cl', 'lib', 'link', 'dumpbin', 'cmake', 'ninja', 'ctest')) {
        $relative = if ($name -in @('cmake', 'ninja', 'ctest')) { "Programs/$name.exe" } else { "VC Tools/bin/Hostx64/x64/$name.exe" }
        $path = Join-Path $fixture $relative
        $null = New-Item -ItemType Directory -Path (Split-Path $path) -Force
        $null = New-Item -ItemType File -Path $path
        $tools[$name] = $path
    }
    foreach ($relative in @('Include/10.0.26100.0/um/Windows.h', 'Include/10.0.26100.0/ucrt/stdio.h',
                            'Lib/10.0.26100.0/um/x64/kernel32.lib', 'Lib/10.0.26100.0/ucrt/x64/libucrt.lib')) {
        $path = Join-Path $values.WindowsSdkDir $relative
        $null = New-Item -ItemType Directory -Path (Split-Path $path) -Force
        $null = New-Item -ItemType File -Path $path
    }
    Test-Case 'x64-layout-path-with-spaces' { Test-WgcToolchainLayout $values $tools }
    Test-Case 'repeat-layout-check' { Test-WgcToolchainLayout $values $tools }
    Test-Case 'reject-requested-x86' { Assert-Rejection { Assert-WgcWindowsTarget 'x86' } 'WGC_WINDOWS_TARGET' }
    foreach ($variable in @('VSCMD_ARG_TGT_ARCH', 'VSCMD_ARG_HOST_ARCH')) {
        Test-Case "reject-wrong-$variable" {
            $invalid = $values.Clone(); $invalid[$variable] = 'x86'
            Assert-Rejection { Test-WgcToolchainLayout $invalid $tools } 'WGC_WINDOWS_TARGET'
        }
    }
    foreach ($name in @('cl', 'lib', 'link', 'dumpbin', 'cmake', 'ninja', 'ctest')) {
        Test-Case "reject-missing-$name" {
            $invalid = $tools.Clone(); $invalid.Remove($name)
            Assert-Rejection { Test-WgcToolchainLayout $values $invalid } "missing $name.exe"
        }
    }
    Test-Case 'reject-shadowed-link' {
        $invalid = $tools.Clone(); $invalid.link = $tools.cmake
        Assert-Rejection { Test-WgcToolchainLayout $values $invalid } 'selected Hostx64/x64'
    }
    Test-Case 'reject-unrelated-ctest' {
        $invalid = $tools.Clone(); $invalid.ctest = $tools.lib
        Assert-Rejection { Test-WgcToolchainLayout $values $invalid } 'ctest.exe must be beside'
    }
    Test-Case 'reject-missing-sdk-version' {
        $invalid = $values.Clone(); $invalid.WindowsSDKVersion = ''
        Assert-Rejection { Test-WgcToolchainLayout $invalid $tools } 'missing WindowsSDKVersion'
    }
    Test-Case 'reject-stale-sdk-version' {
        $invalid = $values.Clone(); $invalid.WindowsSDKVersion = '10.0.99999.0\'
        Assert-Rejection { Test-WgcToolchainLayout $invalid $tools } 'missing selected SDK file'
    }
    Test-Case 'reject-missing-x64-sdk-library' {
        Remove-Item -LiteralPath (Join-Path $values.WindowsSdkDir 'Lib/10.0.26100.0/ucrt/x64/libucrt.lib')
        Assert-Rejection { Test-WgcToolchainLayout $values $tools } 'missing selected SDK file'
    }
    $versionStub = Join-Path $fixture 'version argument probe.ps1'
    # This fixture validates argv at the invoked command boundary, then supplies
    # deterministic output. It does not stand in for native tool qualification.
    Set-Content -LiteralPath $versionStub -Value @'
if ($args.Count -ne 1 -or $args[0] -cne '--version') {
    throw 'Expected exactly one --version argument'
}
$global:LASTEXITCODE = 0
Write-Output $env:WGC_TEST_VERSION_OUTPUT
'@
    $savedVersionOutput = $env:WGC_TEST_VERSION_OUTPUT
    try {
        Test-Case 'cmake-exact-version-argument' {
            $env:WGC_TEST_VERSION_OUTPUT = 'cmake version 4.1.0'
            if ((Invoke-VersionProbe cmake $versionStub) -cne '4.1.0') { throw 'Wrong version' }
        }
        Test-Case 'ninja-exact-version-argument' {
            $env:WGC_TEST_VERSION_OUTPUT = '1.12.1'
            if ((Invoke-VersionProbe ninja $versionStub) -cne '1.12.1') { throw 'Wrong version' }
        }
        Test-Case 'ctest-exact-version-argument' {
            $env:WGC_TEST_VERSION_OUTPUT = 'ctest version 3.21.0'
            if ((Invoke-VersionProbe ctest $versionStub) -cne '3.21.0') { throw 'Wrong version' }
        }
        Test-Case 'reject-old-cmake-version' {
            $env:WGC_TEST_VERSION_OUTPUT = 'cmake version 3.20.0'
            Assert-Rejection { Invoke-VersionProbe cmake $versionStub } 'unsupported cmake version'
        }
        Test-Case 'reject-old-ctest-version' {
            $env:WGC_TEST_VERSION_OUTPUT = 'ctest version 3.20.0'
            Assert-Rejection { Invoke-VersionProbe ctest $versionStub } 'unsupported ctest version'
        }
        Test-Case 'reject-failed-ninja-version-probe' {
            Set-Content -LiteralPath $versionStub -Value '$global:LASTEXITCODE = 7'
            Assert-Rejection { Invoke-VersionProbe ninja $versionStub } 'ninja version probe failed (exit 7)'
        }
    } finally {
        $env:WGC_TEST_VERSION_OUTPUT = $savedVersionOutput
    }
    # A managed PE DLL has numeric file-version metadata on both test hosts but
    # cannot act as an executable MSVC help command. No /? invocation can pass.
    $metadataFixture = Join-Path $PSHOME 'System.Management.Automation.dll'
    foreach ($tool in @('lib', 'link', 'dumpbin')) {
        Test-Case "$tool-file-version-without-help-execution" {
            if ((Invoke-VersionProbe $tool $metadataFixture) -notmatch '^\d+\.\d+\.\d+\.\d+$') {
                throw 'Missing numeric PE file version'
            }
        }
    }
    Test-Case 'reject-old-compiler-file-version' {
        Assert-Rejection { Invoke-VersionProbe cl $metadataFixture } 'unsupported cl version'
    }
    Test-Case 'reject-missing-msvc-file-version' {
        Assert-Rejection { Invoke-VersionProbe lib $tools.lib } 'cannot identify lib file version'
    }
    if ($Native) {
        Test-Case 'native-clean-entry-twice' {
            if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Native tests require Windows' }
            $entry = Join-Path $PSScriptRoot '../../ci/windows.ps1'
            $shell = (Get-Process -Id $PID).Path
            $first = $null
            foreach ($iteration in 1..2) {
                # Each child starts without a VS developer shell, including if
                # this harness was launched from one. Avoid dumping env values.
                $savedPath = $env:PATH
                $cleanPath = $env:__VSCMD_PREINIT_PATH
                if ([string]::IsNullOrWhiteSpace($cleanPath)) { $cleanPath = $savedPath }
                $saved = @{}
                foreach ($variable in @('INCLUDE', 'LIB', 'LIBPATH', 'VSCMD_VER', 'VSCMD_ARG_HOST_ARCH',
                                        'VSCMD_ARG_TGT_ARCH', 'VCToolsInstallDir', 'VCToolsVersion',
                                        'WindowsSdkDir', 'WindowsSDKVersion', '__VSCMD_PREINIT_PATH')) {
                    $saved[$variable] = [Environment]::GetEnvironmentVariable($variable, 'Process')
                    [Environment]::SetEnvironmentVariable($variable, $null, 'Process')
                }
                try {
                    $env:PATH = $cleanPath
                    $json = & $shell -NoLogo -NoProfile -NonInteractive -File $entry
                    if ($LASTEXITCODE -ne 0) { throw "Entry failed: $LASTEXITCODE" }
                    $report = ($json -join "`n") | ConvertFrom-Json
                    if ($report.target -cne 'x64' -or $report.versions.cl -notmatch '^19\.') { throw 'Unexpected report' }
                    if ($null -ne $first -and $first -cne ($json -join "`n")) { throw 'Repeated reports differ' }
                    $first = $json -join "`n"
                    Write-Output "NATIVE_REPORT $first"
                } finally {
                    $env:PATH = $savedPath
                    foreach ($variable in $saved.Keys) { [Environment]::SetEnvironmentVariable($variable, $saved[$variable], 'Process') }
                }
            }
        }
    }
} finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
Write-Output "RESULT executed=$($passed + $failed) passed=$passed failed=$failed skipped=0"
if ($failed -ne 0) { exit 1 }
