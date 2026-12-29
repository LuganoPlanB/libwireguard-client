# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $WorkDirectory,
      [Parameter(Mandatory)] [string] $InputDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../../ci/windows/Environment.psm1') -Force
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$source = Join-Path $PSScriptRoot 'sodium'
$checks = [Collections.Generic.List[object]]::new()
$artifacts = [Collections.Generic.List[object]]::new()
$results = [Collections.Generic.List[object]]::new()
$passed = 0
$failed = 0
if (-not [IO.Path]::IsPathFullyQualified($WorkDirectory) -or (Test-Path -LiteralPath $WorkDirectory)) {
    throw 'WorkDirectory must be an absolute new owned directory; stale builds are rejected'
}
$InputDirectory = [IO.Path]::GetFullPath($InputDirectory)
$environment = Initialize-WgcWindowsEnvironment
$null = New-Item -ItemType Directory -Path $WorkDirectory
$environment | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $WorkDirectory 'environment.json')
$cache = Get-Command ccache.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$launcher = if ($null -eq $cache) { '' } else { $cache.Source }

function Invoke-Check {
    param([string] $Label, [string] $Program, [string[]] $Arguments, [switch] $Reject)
    $log = Join-Path $WorkDirectory "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code = $LASTEXITCODE
    $checks.Add([pscustomobject]@{ label=$Label; program=$Program; arguments=$Arguments
        cwd=(Get-Location).Path; exit=$code; observedAt=[DateTime]::UtcNow.ToString('o')
        log=$log; sha256=(Get-FileHash $log -Algorithm SHA256).Hash })
    if (($Reject -and $code -eq 0) -or (-not $Reject -and $code -ne 0)) { throw "Unexpected exit $code for $Label; see $log" }
    return $log
}
function Test-Case {
    param([string] $Name, [scriptblock] $Body)
    try { & $Body; $script:passed++; Write-Output "PASS $Name" }
    catch { $script:failed++; Write-Output "FAIL ${Name}: $($_.Exception.Message)" }
}
function Test-SodiumArtifactSet {
    param([string] $Build, [string] $Configuration, [string] $Phase)
    $label = "$Configuration-$Phase"
    $junitPath = Join-Path $WorkDirectory "ctest-$label.xml"
    $null = Invoke-Check "ctest-$label" $environment.tools.ctest @('--test-dir', $Build,
        '--output-on-failure', '--no-tests=error', '--output-junit', $junitPath)
    [xml] $junit = Get-Content $junitPath -Raw
    $cases = @($junit.testsuite.testcase)
    $expected = @('sodium_aead_chacha20poly1305','sodium_auth','sodium_generichash','sodium_scalarmult',
        'sodium_scalarmult2','sodium_sodium_core','sodium_randombytes')
    if ($cases.Count -ne 7 -or @(Compare-Object ($expected | Sort-Object) ($cases.name | Sort-Object)).Count -ne 0 -or
        [int]$junit.testsuite.failures -ne 0 -or [int]$junit.testsuite.skipped -ne 0 -or [int]$junit.testsuite.disabled -ne 0) {
        throw 'Expected seven upstream vector/self-tests without skips'
    }
    $library = (Get-Content (Join-Path $Build 'sodium-library.txt') -Raw).Trim()
    $headers = Invoke-Check "headers-$label" $environment.tools.dumpbin @('/nologo','/headers',$library)
    $directives = Invoke-Check "directives-$label" $environment.tools.dumpbin @('/nologo','/directives',$library)
    $machine = [regex]::Matches((Get-Content $headers -Raw), '(?im)^\s*([0-9a-f]+) machine \(')
    if ($machine.Count -eq 0 -or @($machine | Where-Object { $_.Groups[1].Value -ine '8664' }).Count -ne 0) {
        throw 'Expected x64 library members only'
    }
    $suffix = if ($Configuration -eq 'Debug') { 'd' } else { '' }
    $text = Get-Content $directives -Raw
    $defaults = @([regex]::Matches($text, '(?i)[/-]DEFAULTLIB:(?:"([^"]+)"|([^\s]+))') | ForEach-Object {
        ($_.Groups[1].Value + $_.Groups[2].Value).ToLowerInvariant() -replace '\.lib$', ''
    } | Sort-Object -Unique)
    if ("libcmt$suffix" -notin $defaults) { throw 'Missing static CRT directive' }
    foreach ($default in $defaults) {
        # uuid.lib is the selected Windows SDK's GUID definition library. SDK
        # headers used by sodium's Windows support add this pragma directive;
        # it is neither a vendor dependency nor a dynamic CRT selection.
        if ($default -notin @("libcmt$suffix", "libvcruntime$suffix", "libucrt$suffix", 'oldnames', 'advapi32', 'uuid')) {
            throw "Unexpected dependency directive $default"
        }
    }
    $retained = Join-Path $WorkDirectory "artifacts/$label"
    $null = New-Item -ItemType Directory -Path $retained
    $set = @($library) + @($cases | ForEach-Object { Join-Path $Build "$($_.name).exe" })
    $setHashes = @($set | ForEach-Object {
        $path = $_
        $copy = Join-Path $retained ([IO.Path]::GetFileName($path))
        Copy-Item -LiteralPath $path -Destination $copy
        $hash = (Get-FileHash $path -Algorithm SHA256).Hash
        if ((Get-FileHash $copy -Algorithm SHA256).Hash -cne $hash) { throw 'Retained artifact hash mismatch' }
        $entry = [pscustomobject]@{ configuration=$Configuration; phase=$Phase; path=$path
            retainedPath=$copy; sha256=$hash; bytes=(Get-Item $copy).Length }
        $artifacts.Add($entry)
        $entry
    })
    $results.Add([pscustomobject]@{ configuration=$Configuration; phase=$Phase; executed=7; passed=7; failed=0; skipped=0
        observedAt=[DateTime]::UtcNow.ToString('o'); identities=$cases.name; artifacts=$setHashes
        junit=$junitPath; junitSha256=(Get-FileHash $junitPath -Algorithm SHA256).Hash
        headersSha256=(Get-FileHash $headers -Algorithm SHA256).Hash
        directivesSha256=(Get-FileHash $directives -Algorithm SHA256).Hash })
}
$initialLocation = Get-Location
try {
    Set-Location $WorkDirectory
    foreach ($control in @('missing', 'corrupt', 'stale')) {
        Test-Case "reject-$control-input" {
            $inputs = Join-Path $WorkDirectory "inputs-$control"
            $null = New-Item -ItemType Directory $inputs
            $lock = Get-Content (Join-Path $root 'deps.lock') -Raw | ConvertFrom-Json
            foreach ($dependency in $lock.dependencies) {
                if ($dependency.name -ne 'libsodium') {
                    Copy-Item (Join-Path $InputDirectory $dependency.archive) $inputs
                } elseif ($control -ne 'missing') {
                    # Corrupt and obsolete archives must both fail the locked digest.
                    [IO.File]::WriteAllText((Join-Path $inputs $dependency.archive), "invalid-$control-archive")
                }
            }
            $build = Join-Path $WorkDirectory "reject-$control"
            $log = Invoke-Check "reject-$control" $environment.tools.cmake @('-S', $source, '-B', $build,
                '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Debug', "-DWGC_INPUT_DIR=$inputs") -Reject
            $diagnostic = if ($control -eq 'missing') { 'Missing locked input' } else { 'Locked input mismatch: libsodium' }
            if ((Get-Content $log -Raw) -notmatch $diagnostic -or (Test-Path (Join-Path $build 'private-deps'))) {
                throw 'Expected locked-input rejection before extraction'
            }
        }
    }
    foreach ($control in @('exact', 'case-alias')) {
        Test-Case "reject-contained-$control" {
            # Disposable archive copies deliberately live in a correctly owned
            # replacement tree. Rejection must preserve its marker and bytes.
            $build = Join-Path $WorkDirectory "contained-$control"
            $dependencyRoot = Join-Path $build 'private-deps'
            $inputs = Join-Path $dependencyRoot 'inputs'
            $null = New-Item -ItemType Directory -Path $inputs
            Copy-Item (Join-Path $InputDirectory '*') $inputs
            $marker = Join-Path $dependencyRoot '.wgc-owned'
            $buildIdentity = [IO.Path]::GetFullPath($build).Replace('\', '/')
            [IO.File]::WriteAllText($marker, "WireGuardClient private dependencies v1`n$buildIdentity`n")
            $before = @(Get-ChildItem -LiteralPath $dependencyRoot -Recurse -File | Sort-Object FullName | ForEach-Object {
                "$($_.FullName):$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)"
            })
            $alias = if ($control -eq 'case-alias') { $inputs.ToUpperInvariant() } else { $inputs }
            if ($control -eq 'case-alias' -and [string]::Equals($alias, $inputs, [StringComparison]::Ordinal)) {
                throw 'Case-alias control must use a distinct spelling'
            }
            $log = Invoke-Check "reject-contained-$control" $environment.tools.cmake @('-S', $source, '-B', $build,
                '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Debug', "-DWGC_INPUT_DIR=$alias") -Reject
            if ((Get-Content $log -Raw) -notmatch 'WGC_WINDOWS_INPUT_CONTAINMENT') {
                throw 'Expected Windows containment rejection before shared tree replacement'
            }
            $after = @(Get-ChildItem -LiteralPath $dependencyRoot -Recurse -File | Sort-Object FullName | ForEach-Object {
                "$($_.FullName):$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)"
            })
            if (@(Compare-Object $before $after).Count -ne 0) { throw 'Contained inputs changed during rejection' }
        }
    }
    foreach ($configuration in @('Debug', 'Release')) {
        Test-Case "sodium-$configuration" {
            $build = Join-Path $WorkDirectory $configuration
            $null = Invoke-Check "configure-$configuration" $environment.tools.cmake @('-S', $source, '-B', $build,
                '-G', 'Ninja', "-DCMAKE_BUILD_TYPE=$configuration", "-DWGC_INPUT_DIR=$InputDirectory",
                "-DCMAKE_C_COMPILER_LAUNCHER=$launcher")
            $null = Invoke-Check "build-$configuration" $environment.tools.cmake @('--build', $build, '--verbose')
            Test-SodiumArtifactSet $build $configuration initial
            # Reconfiguration must replace edited extracts and invalidate project stamps.
            $header = Join-Path $build 'private-deps/source/libsodium-1.0.23/src/libsodium/include/sodium.h'
            Add-Content $header 'WGC_STALE_EXTRACT_CONTROL'
            $null = Invoke-Check "reconfigure-$configuration" $environment.tools.cmake @('-S', $source, '-B', $build)
            if ((Get-Content $header -Raw) -match 'WGC_STALE_EXTRACT_CONTROL' -or
                (Test-Path (Join-Path $build 'private-deps/sodium-install/lib/libsodium.lib'))) {
                throw 'Stale dependency tree or artifact survived configuration'
            }
            $null = Invoke-Check "rebuild-$configuration" $environment.tools.cmake @('--build', $build, '--verbose')
            Test-SodiumArtifactSet $build $configuration rebuilt
        }
    }
} finally {
    Set-Location $initialLocation
    [pscustomobject]@{ host=$environment.host; checks=$checks.ToArray(); artifacts=$artifacts.ToArray()
        testResults=$results.ToArray(); passed=$passed; failed=$failed; skipped=0; compilerLauncher=$launcher } |
        ConvertTo-Json -Depth 7 | Set-Content (Join-Path $WorkDirectory 'evidence.json')
}
Write-Output "RESULT executed=$($passed + $failed) passed=$passed failed=$failed skipped=0"
if ($failed) { exit 1 }
