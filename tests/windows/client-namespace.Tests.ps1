# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $WorkDirectory, [string] $Clock, [string] $Consumer)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$null=New-Item -ItemType Directory -Path $WorkDirectory
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffNamespace.cs')
Add-Type -TypeDefinition @'
using System;
using System.Text;
public static class WgcStlFixture {
    static void U16(byte[] b,int p,ushort n){BitConverter.GetBytes(n).CopyTo(b,p);}
    static void U32(byte[] b,int p,uint n){BitConverter.GetBytes(n).CopyTo(b,p);}
    static void Text(byte[] b,int p,string s){Encoding.ASCII.GetBytes(s).CopyTo(b,p);}
    public static byte[] Object(bool big) {
        int h=big?56:20, stride=big?20:18, storage=big?18:16, data=h+120;
        string dirs=" /alternatename:_Avx2WmemEnabled=_Avx2WmemEnabledWeakValue ";
        string[] names={"sys_now","_Avx2WmemEnabledWeakValue","_Avx2WmemEnabled"};
        string strings=string.Join("\0",names)+"\0";
        int start=data+1+dirs.Length;
        byte[] b=new byte[start+6*stride+4+strings.Length];
        if(big) {
            U16(b,2,65535);U16(b,4,2);U16(b,6,0x8664);
            byte[] id={0xc7,0xa1,0xba,0xd1,0xee,0xba,0xa9,0x4b,0xaf,0x20,0xfa,0xf6,0x6a,0xa4,0xdc,0xb8};id.CopyTo(b,12);
            U32(b,44,3);U32(b,48,(uint)start);U32(b,52,6);
        } else {U16(b,0,0x8664);U16(b,2,3);U32(b,8,(uint)start);U32(b,12,6);}
        Text(b,h,".text");U32(b,h+16,1);U32(b,h+20,(uint)data);U32(b,h+36,0x60500020);b[data]=0xc3;
        Text(b,h+40,".drectve");U32(b,h+56,(uint)dirs.Length);U32(b,h+60,(uint)(data+1));U32(b,h+76,0x100a00);Text(b,data+1,dirs);
        Text(b,h+80,".bss");U32(b,h+96,4);U32(b,h+116,0xc0301080);
        int offset=4;
        for(int i=0;i<3;i++) {
            int p=start+i*stride;U32(b,p+4,(uint)offset);offset+=names[i].Length+1;
            if(i<2)U16(b,p+12,(ushort)(i==0?1:3));b[p+storage]=2;
        }
        int sec=start+3*stride;Text(b,sec,".bss");U16(b,sec+12,3);b[sec+storage]=3;b[sec+storage+1]=1;U32(b,sec+stride,4);b[sec+stride+14]=2;
        int feat=start+5*stride;Text(b,feat,"@feat.00");U16(b,feat+12,65535);if(big)U16(b,feat+14,65535);b[feat+storage]=3;U32(b,feat+8,0x800);
        U32(b,start+6*stride,(uint)(4+strings.Length));Text(b,start+6*stride+4,strings);return b;
    }
}
'@
$passed=0;$failed=0
function Test-Case([string]$Name,[scriptblock]$Body) {
    try {& $Body;$script:passed++;Write-Output "PASS $Name"}
    catch {$script:failed++;Write-Output "FAIL ${Name}: $($_.Exception.Message)"}
}
foreach($big in @($false,$true)) {
    $bytes=[WgcStlFixture]::Object($big)
    $object=[WgcCoffNamespace+ObjectFile]::new($bytes)
    $header=if($big){56}else{20}
    Test-Case "stl-positive-$big" {
        $inputPath=Join-Path $WorkDirectory "stl-$big.obj"
        [IO.File]::WriteAllBytes($inputPath,$bytes)
        $output=Join-Path $WorkDirectory "stl-$big"
        $members=[WgcCoffNamespace]::Build(@($inputPath),$output)
        $null=[WgcCoffNamespace]::Audit(@($inputPath),$output)
        $vendor=Join-Path $output $members[0].Output
        $mapped=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes($vendor))
        if(-not $mapped.CompilerDefinitions.Contains('_Avx2WmemEnabledWeakValue')){throw 'STL metadata renamed or lost'}
        if([WgcCoffNamespace]::DefinitionCount(@($vendor),'wgc_private_sys_now') -ne 1 -or
           [WgcCoffNamespace]::DefinitionCount(@($vendor),'sys_now') -ne 0){throw 'Clock definition API mismatch'}
        if([WgcCoffNamespace]::DefinitionCount(@($vendor,$vendor),'wgc_private_sys_now') -ne 2){throw 'Duplicate clock count missed'}
        $consumers=[WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$true)
        $null=[WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$false)
        $shared=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes((Join-Path $output "consumers/$($consumers[0].Output)")))
        if(-not $shared.CompilerDefinitions.Contains('_Avx2WmemEnabledWeakValue')){throw 'Shared consumer metadata changed'}
    }
    foreach($mutation in @('token-prefix','token-suffix','token-case','token-target','missing-token','size','flags','data','relocation','selection','value','missing-definition','duplicate-definition')) {
        Test-Case "stl-reject-$big-$mutation" {
            $changed=[byte[]]$bytes.Clone()
            $directive=[BitConverter]::ToUInt32($changed,$header+60)
            $definition=@($object.Symbols | Where-Object Name -ceq '_Avx2WmemEnabledWeakValue')[0]
            $section=@($object.Symbols | Where-Object {$_.Section -eq 3 -and $_.Storage -eq 3})[0]
            switch($mutation) {
                token-prefix {$changed[$directive]=88}
                token-suffix {$changed[$directive+[BitConverter]::ToUInt32($changed,$header+56)-1]=88}
                token-case {$changed[$directive+2]=65}
                token-target {$changed[$directive+[BitConverter]::ToUInt32($changed,$header+56)-2]=88}
                missing-token {[Array]::Clear($changed,$directive,[BitConverter]::ToUInt32($changed,$header+56))}
                size {[BitConverter]::GetBytes([uint32]8).CopyTo($changed,$header+96)}
                flags {$changed[$header+118]=$changed[$header+118] -bxor 0x10}
                data {[BitConverter]::GetBytes([uint32]($header+120)).CopyTo($changed,$header+100)}
                relocation {$changed[$header+112]=1}
                selection {$changed[$section.Offset+$object.SymbolSize+14]=3}
                value {$changed[$definition.Offset+8]=1}
                missing-definition {$changed[$definition.Offset+$object.SymbolSize-2]=3}
                duplicate-definition {
                    $alias=@($object.Symbols | Where-Object Name -ceq '_Avx2WmemEnabled')[0]
                    [Array]::Copy($changed,$definition.Offset+4,$changed,$alias.Offset+4,4)
                    [BitConverter]::GetBytes([uint16]3).CopyTo($changed,$alias.Offset+12)
                }
            }
            $rejected=$false
            try {$null=[WgcCoffNamespace+ObjectFile]::new($changed)} catch {
                if($_.Exception.Message -notmatch 'WGC_COFF:'){throw};$rejected=$true
            }
            if(-not $rejected){throw 'Malformed STL fallback accepted'}
        }
    }
}
if($Clock) {
    Test-Case native-clock-consumer {
        if(-not $Consumer){throw 'Native consumer archive required with Clock'}
        $output=Join-Path $WorkDirectory 'native'
        $vendor=Join-Path $WorkDirectory 'stl-False.obj'
        $vendorBytes=[WgcStlFixture]::Object($false)
        $vendorObject=[WgcCoffNamespace+ObjectFile]::new($vendorBytes)
        [Text.Encoding]::ASCII.GetBytes('foreign').CopyTo($vendorBytes,$vendorObject.Strings+4)
        $vendor=Join-Path $WorkDirectory 'vendor-without-clock.obj'
        [IO.File]::WriteAllBytes($vendor,$vendorBytes)
        $null=[WgcCoffNamespace]::Build(@($vendor),$output)
        $null=[WgcCoffNamespace]::Audit(@($vendor),$output)
        $consumers=[WgcCoffNamespace]::Consumers(@($vendor),@($Clock,$Consumer),$output,$true)
        $null=[WgcCoffNamespace]::Consumers(@($vendor),@($Clock,$Consumer),$output,$false)
        $mappedClock=Join-Path $output "consumers/$($consumers[0].Output)"
        if([WgcCoffNamespace]::DefinitionCount(@($mappedClock),'wgc_private_sys_now') -ne 1){throw 'Native clock not mapped exactly once'}
        foreach($bridge in @('wgc_private_clock_initialize','wgc_private_clock_status','wgc_private_clock_stop')) {
            if([WgcCoffNamespace]::DefinitionCount(@($mappedClock),$bridge) -ne 1){throw 'Private clock bridge changed'}
        }
        $originalClock=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes($Clock))
        foreach($symbol in @($originalClock.Symbols | Where-Object {$_.Definition -and $_.Name.StartsWith('?')})) {
            if([WgcCoffNamespace]::DefinitionCount(@($mappedClock),$symbol.Name) -ne
               [WgcCoffNamespace]::DefinitionCount(@($Clock),$symbol.Name)){throw 'First-party C++ definition changed'}
        }
        if($consumers.Count -lt 10){throw 'Expected complete C++ production consumer archive'}
    }
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
