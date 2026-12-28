# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

Set-StrictMode -Version Latest

function Assert-WgcWindowsTarget {
    param([string] $TargetArchitecture)
    if ($TargetArchitecture -cne 'x64') {
        throw 'WGC_WINDOWS_TARGET: only the native x64 target is supported'
    }
}

function Import-WgcDeveloperEnvironment {
    param([string] $InstallationPath)
    $developerScript = Join-Path $InstallationPath 'Common7/Tools/VsDevCmd.bat'
    if (-not (Test-Path -LiteralPath $developerScript -PathType Leaf)) {
        throw 'WGC_WINDOWS_VS: VsDevCmd.bat is missing'
    }
    # cmd expands these characters even inside quoted strings. VS paths with
    # spaces are supported; ambiguous command text must never be evaluated.
    if ($developerScript -match '["%!\r\n]') {
        throw 'WGC_WINDOWS_VS: unsupported characters in the VS installation path'
    }
    $command = 'call "{0}" -no_logo -arch=x64 -host_arch=x64 >nul && set' -f $developerScript
    # Keep the environment in memory only. Do not print or persist it: a caller
    # can have unrelated credentials in its process environment.
    $environmentLines = @(& "$env:SystemRoot/System32/cmd.exe" /d /s /c $command 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw 'WGC_WINDOWS_VS: x64 developer environment activation failed'
    }
    foreach ($line in $environmentLines) {
        if ($line -match '^([^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
        }
    }
}

function Get-WgcEnvironmentValues {
    $values = @{}
    foreach ($name in @('VSCMD_ARG_HOST_ARCH', 'VSCMD_ARG_TGT_ARCH',
                        'VCToolsInstallDir', 'VCToolsVersion',
                        'WindowsSdkDir', 'WindowsSDKVersion')) {
        $values[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    return $values
}

function Get-WgcToolPaths {
    $tools = [ordered]@{}
    foreach ($name in @('cl', 'lib', 'link', 'dumpbin', 'cmake', 'ninja')) {
        $command = Get-Command "$name.exe" -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -eq $command) {
            throw "WGC_WINDOWS_TOOL: missing $name.exe"
        }
        $tools[$name] = $command.Source
    }
    $tools['ctest'] = Join-Path (Split-Path $tools['cmake']) 'ctest.exe'
    return $tools
}

function Test-WgcToolchainLayout {
    param([System.Collections.IDictionary] $Values, [System.Collections.IDictionary] $Tools)
    foreach ($name in @('VSCMD_ARG_HOST_ARCH', 'VSCMD_ARG_TGT_ARCH')) {
        if ($Values[$name] -cne 'x64') {
            throw "WGC_WINDOWS_TARGET: $name must be x64"
        }
    }
    foreach ($name in @('VCToolsInstallDir', 'VCToolsVersion', 'WindowsSdkDir', 'WindowsSDKVersion')) {
        if ([string]::IsNullOrWhiteSpace($Values[$name])) {
            throw "WGC_WINDOWS_SDK: missing $name"
        }
    }
    $compilerDirectory = Join-Path $Values['VCToolsInstallDir'] 'bin/Hostx64/x64'
    foreach ($name in @('cl', 'lib', 'link', 'dumpbin', 'cmake', 'ninja', 'ctest')) {
        if (-not $Tools.Contains($name) -or
            [string]::IsNullOrWhiteSpace($Tools[$name]) -or
            -not (Test-Path -LiteralPath $Tools[$name] -PathType Leaf)) {
            throw "WGC_WINDOWS_TOOL: missing $name.exe"
        }
        if ($name -in @('cl', 'lib', 'link', 'dumpbin')) {
            $expected = [IO.Path]::GetFullPath((Join-Path $compilerDirectory "$name.exe"))
            if (-not [string]::Equals([IO.Path]::GetFullPath($Tools[$name]), $expected,
                                      [StringComparison]::OrdinalIgnoreCase)) {
                throw "WGC_WINDOWS_TARGET: $name.exe is not from the selected Hostx64/x64 toolset"
            }
        }
    }
    $expectedCTest = [IO.Path]::GetFullPath((Join-Path (Split-Path $Tools['cmake']) 'ctest.exe'))
    if (-not [string]::Equals([IO.Path]::GetFullPath($Tools['ctest']), $expectedCTest,
                              [StringComparison]::OrdinalIgnoreCase)) {
        throw 'WGC_WINDOWS_TOOL: ctest.exe must be beside the selected cmake.exe'
    }
    $sdkVersion = $Values['WindowsSDKVersion'].TrimEnd([char[]]'\/')
    foreach ($relative in @("Include/$sdkVersion/um/Windows.h", "Include/$sdkVersion/ucrt/stdio.h",
                            "Lib/$sdkVersion/um/x64/kernel32.lib", "Lib/$sdkVersion/ucrt/x64/libucrt.lib")) {
        if (-not (Test-Path -LiteralPath (Join-Path $Values['WindowsSdkDir'] $relative) -PathType Leaf)) {
            throw "WGC_WINDOWS_SDK: missing selected SDK file $relative"
        }
    }
}

function Get-WgcToolVersion {
    param([string] $Name, [string] $Path)
    if ($Name -in @('cl', 'lib', 'link', 'dumpbin')) {
        # MSVC help is not a version API: valid tools can exit 1100 for /?.
        # Numeric PE version metadata also avoids localized banner parsing.
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        if ($info.FileMajorPart -le 0) {
            throw "WGC_WINDOWS_TOOL: cannot identify $Name file version"
        }
        $version = [version]::new($info.FileMajorPart, $info.FileMinorPart,
                                 $info.FileBuildPart, $info.FilePrivatePart)
    } else {
        # A scalar string splat expands into characters. Pass this argument
        # literally so the native process receives exactly one --version.
        $lines = @(& $Path '--version' 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "WGC_WINDOWS_TOOL: $Name version probe failed (exit $LASTEXITCODE)"
        }
        $text = $lines -join "`n"
        $pattern = if ($Name -eq 'cmake') {
            '(?m)^cmake version (\d+\.\d+(?:\.\d+)?)'
        } elseif ($Name -eq 'ctest') {
            '(?m)^ctest version (\d+\.\d+(?:\.\d+)?)'
        } else {
            '(?m)^(\d+\.\d+(?:\.\d+)?)\s*$'
        }
        if ($text -notmatch $pattern) {
            throw "WGC_WINDOWS_TOOL: cannot identify $Name version"
        }
        $version = [version] $Matches[1]
    }
    if (($Name -eq 'cl' -and $version -lt [version]'19.28') -or
        ($Name -in @('cmake', 'ctest') -and $version -lt [version]'3.21') -or
        ($Name -eq 'ninja' -and $version -lt [version]'1.10')) {
        throw "WGC_WINDOWS_TOOL: unsupported $Name version $version"
    }
    return $version.ToString()
}

function Initialize-WgcWindowsEnvironment {
    param([string] $TargetArchitecture = 'x64')
    Assert-WgcWindowsTarget $TargetArchitecture
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        -not [Environment]::Is64BitOperatingSystem -or
        -not [Environment]::Is64BitProcess) {
        throw 'WGC_WINDOWS_HOST: use a 64-bit PowerShell process on Windows x64'
    }
    if ($env:PROCESSOR_ARCHITECTURE -cne 'AMD64') {
        throw 'WGC_WINDOWS_HOST: a native AMD64 host is required'
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'WGC_WINDOWS_VS: vswhere.exe is missing; install the VS C++ tools separately'
    }
    $installations = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
    if ($LASTEXITCODE -ne 0 -or $installations.Count -ne 1 -or
        [string]::IsNullOrWhiteSpace($installations[0])) {
        throw 'WGC_WINDOWS_VS: no complete Visual Studio C++ x64 installation found'
    }
    Import-WgcDeveloperEnvironment $installations[0]
    $values = Get-WgcEnvironmentValues
    $tools = Get-WgcToolPaths
    Test-WgcToolchainLayout $values $tools
    $versions = [ordered]@{}
    foreach ($name in @('cl', 'lib', 'link', 'dumpbin', 'cmake', 'ninja', 'ctest')) {
        $versions[$name] = Get-WgcToolVersion $name $tools[$name]
    }
    # This allowlist is the complete public report. Never serialize $env:.
    return [pscustomobject][ordered]@{
        schema = 1
        host = [Environment]::MachineName
        os = [Environment]::OSVersion.VersionString
        powershell = $PSVersionTable.PSVersion.ToString()
        target = 'x64'
        visualStudio = $installations[0]
        vcToolsVersion = $values['VCToolsVersion']
        sdkVersion = $values['WindowsSDKVersion'].TrimEnd([char[]]'\/')
        sdkDirectory = $values['WindowsSdkDir']
        tools = $tools
        versions = $versions
    }
}

Export-ModuleMember -Function Assert-WgcWindowsTarget, Test-WgcToolchainLayout, Initialize-WgcWindowsEnvironment
