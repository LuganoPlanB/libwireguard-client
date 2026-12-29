# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $VendorsFile,
      [Parameter(Mandatory)][string] $ConsumersFile,
      [Parameter(Mandatory)][string] $Library,
      [Parameter(Mandatory)][string] $Librarian,
      [string] $PackageRootsFile)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$vendors=@(Get-Content -LiteralPath $VendorsFile -Raw | ConvertFrom-Json)
$namespace="$Library.namespace"
if(Test-Path -LiteralPath $namespace){Remove-Item -LiteralPath $namespace -Recurse -Force}
$consumers=@(Get-Content -LiteralPath $ConsumersFile -Raw | ConvertFrom-Json)
if($PackageRootsFile) {
    if(-not ('WgcCoffNamespace' -as [type])){Add-Type -Path (Join-Path $PSScriptRoot 'CoffNamespace.cs')}
    Add-Type -Path (Join-Path $PSScriptRoot 'CoffPackage.cs')
    $roots=[string[]]@(Get-Content -LiteralPath $PackageRootsFile -Raw | ConvertFrom-Json)
    $audit=[Collections.Generic.List[object]]::new()
    $packaged=@{}
    foreach($kind in @('vendors','consumers')) {
        $inputs=if($kind -eq 'vendors'){$vendors}else{$consumers}
        $objects=[WgcCoffNamespace]::ExtractInputs($inputs,"$Library.package/producer/$kind")
        $directory="$Library.package/$kind"
        $null=New-Item -ItemType Directory -Path $directory -Force
        $mappedPaths=[Collections.Generic.List[string]]::new()
        foreach($object in $objects) {
            $original=[IO.File]::ReadAllBytes($object)
            $mapped=[WgcCoffPackage]::Map($original,$roots)
            $changed=[WgcCoffPackage]::Audit($original,$mapped,$roots)
            $null=[WgcCoffNamespace+ObjectFile]::new($mapped)
            $path=Join-Path $directory ([IO.Path]::GetFileName($object))
            [IO.File]::WriteAllBytes($path,$mapped)
            $mappedPaths.Add($path)
            $audit.Add([pscustomobject]@{original=$object;packaged=$path;bytes=$mapped.Length;changedPathBytes=$changed;
                originalSha256=(Get-FileHash -LiteralPath $object -Algorithm SHA256).Hash;
                packagedSha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash})
        }
        $packaged[$kind]=[string[]]$mappedPaths.ToArray()
    }
    $audit | ConvertTo-Json -Depth 4 | Set-Content "$Library.package-audit.json"
    $vendors=$packaged.vendors;$consumers=$packaged.consumers
}
& (Join-Path $PSScriptRoot 'Namespace-Coff.ps1') -Inputs $vendors -OutputDirectory $namespace
$members=[WgcCoffNamespace]::Consumers($vendors,$consumers,$namespace,$true)
$members | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $namespace 'consumers/inventory.json')
& (Join-Path $PSScriptRoot 'Assemble-Coff.ps1') -VendorInputs $vendors -ConsumerInputs $consumers `
    -NamespaceDirectory $namespace -Library $Library -Librarian $Librarian
if($PackageRootsFile) {
    $bytes=[IO.File]::ReadAllBytes($Library)
    [WgcCoffPackage]::NoProducerPaths($bytes,$roots)
    $personalRoots=[string[]]@([Environment]::GetFolderPath('UserProfile'),[Environment]::GetFolderPath('LocalApplicationData'),
        [Environment]::GetFolderPath('ApplicationData'),[IO.Path]::GetTempPath() | Where-Object {$_} | Sort-Object -Unique)
    [WgcCoffPackage]::NoPersonalPaths($bytes,$personalRoots)
}
$clockDefinitions=[WgcCoffNamespace]::DefinitionCount(@($Library),'wgc_private_sys_now')
if($clockDefinitions -ne 1){throw 'WGC_CLIENT_CLOCK: expected exactly one private sys_now definition'}
Write-Output 'COFF client clock-definitions=1'
