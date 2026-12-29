# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $BuildDirectory,
      [Parameter(Mandatory)][string] $Linker,
      [Parameter(Mandatory)][string] $Librarian,
      [Parameter(Mandatory)][string] $Compiler,
      [Parameter(Mandatory)][string] $ClientObject,
      [Parameter(Mandatory)][string] $CollisionLibrary,
      [Parameter(Mandatory)][ValidateSet('Debug','Release')][string] $Configuration)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
Add-Type -Path (Join-Path $root 'cmake/windows/CoffNamespace.cs')
$work=Join-Path $BuildDirectory ('link-controls/run-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work -Force
$bundle=Join-Path $BuildDirectory 'wgc_coff_bundle.lib'
$inputs=Get-Content (Join-Path $BuildDirectory 'wgc_coff_bundle.inputs.json') -Raw | ConvertFrom-Json
function Read-NamespaceObjects([string]$Response,[string]$NamespaceDirectory) {
    $namespace=[IO.Path]::GetFullPath($NamespaceDirectory).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    if(-not (Test-Path -LiteralPath $namespace -PathType Container) -or
        ((Get-Item -LiteralPath $namespace -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'COFF control requires the actual namespace directory'
    }
    $paths=[Collections.Generic.List[string]]::new()
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($line in Get-Content -LiteralPath $Response) {
        if($line -notmatch '^"([^"\r\n]+)"$'){throw 'Invalid namespace response entry'}
        $relative=$Matches[1].Replace('\','/')
        if([IO.Path]::IsPathRooted($relative) -or $relative -match '[:]|(^|/)\.\.?(/|$)' -or
            -not $relative.EndsWith('.obj',[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Response entry must name a relative namespace object'
        }
        $relative=$relative.Replace('/',[IO.Path]::DirectorySeparatorChar)
        $path=[IO.Path]::GetFullPath((Join-Path $namespace $relative))
        if(-not $path.StartsWith($namespace+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or
            -not (Test-Path -LiteralPath $path -PathType Leaf) -or -not $seen.Add($path)) {
            throw 'Missing, duplicate or out-of-namespace response object'
        }
        $component=$path
        while($component -ine $namespace) {
            if((Get-Item -LiteralPath $component -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Response object or parent directory is a link'
            }
            $component=[IO.Path]::GetDirectoryName($component)
        }
        $paths.Add($path)
    }
    if($paths.Count -eq 0){throw 'Empty namespace response'}
    return $paths.ToArray()
}
# Assemble-Coff invokes the librarian from this namespace and writes relative
# entries. Resolve them here before reading symbols or constructing a candidate;
# never reinterpret them against the negative test's working directory.
$objects=@(Read-NamespaceObjects "$bundle.objects.rsp" (Join-Path $BuildDirectory 'namespace'))
$checks=[Collections.Generic.List[object]]::new()
$passed=0;$failed=0
function Invoke-Native([string] $Label,[string] $Program,[string[]] $Arguments) {
    $log=Join-Path $work "$Label.log"
    & $Program @Arguments > $log 2>&1
    $code=$LASTEXITCODE
    $checks.Add([pscustomobject]@{label=$Label;program=$Program;arguments=$Arguments;cwd=(Get-Location).Path;exit=$code
        log=$log;sha256=(Get-FileHash $log -Algorithm SHA256).Hash;observedAt=[DateTime]::UtcNow.ToString('o')})
    return [pscustomobject]@{exit=$code;log=$log}
}
function Check([string] $Name,[scriptblock] $Body) {
    try { & $Body;$script:passed++;Write-Output "PASS $Name" }
    catch {$script:failed++;Write-Output "FAIL ${Name}: $($_.Exception.Message)"}
}
function Link([string] $Name,[string[]] $Libraries,[string[]] $Extra=@()) {
    Invoke-Native $Name $Linker (@('/nologo','/machine:x64','/subsystem:console',"/out:$work/$Name.exe",$ClientObject)+
        $Extra+$Libraries+@('kernel32.lib','ws2_32.lib','synchronization.lib','advapi32.lib','uuid.lib'))
}
Check positive-link-and-run {
    $result=Link positive @($bundle,$CollisionLibrary)
    if($result.exit -ne 0){throw 'Positive ordinary link failed'}
    $result=Invoke-Native positive-run (Join-Path $work 'positive.exe') @()
    if($result.exit -ne 0){throw 'Positive stack/collision client failed'}
}
Check missing-object-rejected {
    $remove=@($objects | Where-Object {
        $object=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes($_))
        @($object.Symbols|Where-Object {$_.Definition -and $_.Name -ceq 'wgc_private_wg_device_new'}).Count -ne 0
    })
    if($remove.Count -ne 1){throw 'Expected one device object for missing-member control'}
    $response=Join-Path $work 'missing.rsp'
    @($objects|Where-Object {$_ -cne $remove[0]}|ForEach-Object {'"'+$_+'"'}) | Set-Content $response
    $missing=Join-Path $work 'missing.lib'
    $result=Invoke-Native missing-library $Librarian @('/nologo','/machine:x64',"/out:$missing","@$response")
    if($result.exit -ne 0){throw 'Could not construct missing-member candidate'}
    $rejected=$false
    try {$null=[WgcCoffNamespace]::AuditFlat($missing,$objects)} catch {if($_.Exception.Message -notmatch 'member count mismatch'){throw};$rejected=$true}
    if(-not $rejected){throw 'Missing-member candidate passed inspection'}
    $result=Link missing @($missing,$CollisionLibrary)
    if($result.exit -eq 0 -or (Get-Content $result.log -Raw) -notmatch 'wgc_private_wg_device_new'){throw 'Missing device object did not fail the native link'}
}
Check raw-vendor-collision-rejected {
    $raw=@($inputs.vendors)+@($inputs.consumers)
    $result=Link raw-collision (@($CollisionLibrary)+$raw)
    if($result.exit -eq 0 -or (Get-Content $result.log -Raw) -notmatch 'LNK2005'){throw 'Raw vendor collision did not fail the native link'}
}
Check mixed-crt-rejected {
    $flag=if($Configuration -eq 'Debug'){'/MDd'}else{'/MD'}
    $object=Join-Path $work 'wrong-crt.obj'
    $result=Invoke-Native wrong-crt-compile $Compiler @('/nologo','/c','/EHsc','/std:c++20',$flag,"/Fo$object",(Join-Path $PSScriptRoot 'coff/wrong-crt.cpp'))
    if($result.exit -ne 0){throw 'Could not compile deliberate dynamic-CRT object'}
    $result=Link wrong-crt @($bundle,$CollisionLibrary) @($object)
    if($result.exit -eq 0 -or (Get-Content $result.log -Raw) -notmatch 'LNK2038' -or
        (Get-Content $result.log -Raw) -notmatch 'RuntimeLibrary'){throw 'Mixed CRT did not fail with the expected RuntimeLibrary mismatch'}
}
[pscustomobject]@{checks=$checks.ToArray();executed=$passed+$failed;passed=$passed;failed=$failed;skipped=0} |
    ConvertTo-Json -Depth 6 | Set-Content (Join-Path $work 'evidence.json')
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
