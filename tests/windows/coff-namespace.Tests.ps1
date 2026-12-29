# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $WorkDirectory,
      [string[]] $SodiumLibraries=@())
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if((Test-Path -LiteralPath $WorkDirectory) -and -not (Test-Path -LiteralPath $WorkDirectory -PathType Container)){throw 'WorkDirectory must be a directory'}
# Each CTest invocation retains a fresh run beneath its owned build scratch.
# Repeated ctest never consumes fixtures from an earlier invocation.
$WorkDirectory=Join-Path $WorkDirectory ('run-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $WorkDirectory -Force
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffNamespace.cs')
Add-Type -TypeDefinition @'
using System;
using System.Text;
public static class WgcCoffFixture {
    static void U16(byte[] b, int p, ushort n) { Array.Copy(BitConverter.GetBytes(n),0,b,p,2); }
    static void U32(byte[] b, int p, uint n) { Array.Copy(BitConverter.GetBytes(n),0,b,p,4); }
    static void Text(byte[] b, int p, string s) { Encoding.ASCII.GetBytes(s).CopyTo(b,p); }
    public static byte[] Object(bool big) {
        int header=big?56:20, stride=big?20:18, data=header+120;
        string dirs=" /DEFAULTLIB:LIBCMT /FAILIFMISMATCH:\"RuntimeLibrary=MT_StaticRelease\"";
        string strings="sys_now\0vendor_fn\0__security_check_cookie\0";
        int symbols=data+4+dirs.Length+4+10;
        byte[] b=new byte[symbols+7*stride+4+strings.Length];
        if(big) {
            U16(b,2,65535);U16(b,4,2);U16(b,6,0x8664);
            byte[] id={0xc7,0xa1,0xba,0xd1,0xee,0xba,0xa9,0x4b,0xaf,0x20,0xfa,0xf6,0x6a,0xa4,0xdc,0xb8};id.CopyTo(b,12);
            U32(b,44,3);U32(b,48,(uint)symbols);U32(b,52,7);
        } else { U16(b,0,0x8664);U16(b,2,3);U32(b,8,(uint)symbols);U32(b,12,7); }
        Text(b,header,".text");U32(b,header+16,4);U32(b,header+20,(uint)data);
        U32(b,header+24,(uint)(symbols-10));U16(b,header+32,1);U32(b,header+36,0x60501020);
        Text(b,header+40,".drectve");U32(b,header+56,(uint)dirs.Length);U32(b,header+60,(uint)(data+4));U32(b,header+76,0x100a00);
        Text(b,header+80,".gfids$y");U32(b,header+96,4);U32(b,header+100,(uint)(data+4+dirs.Length));U32(b,header+116,0x40300040);
        b[data]=0xc3;Text(b,data+4,dirs);U32(b,data+4+dirs.Length,1);
        U32(b,symbols-6,1);U16(b,symbols-2,4);
        int storage=big?18:16;
        for(int i=0;i<4;i++) {
            int p=symbols+i*stride;U32(b,p+4,(uint)(i==0?4:i==3?22:12));
            if(i<2)U16(b,p+12,1);
            b[p+storage]=2;
        }
        int section=symbols+4*stride;Text(b,section,".text");U16(b,section+12,1);b[section+storage]=3;b[section+storage+1]=1;
        b[section+stride+14]=2; // COMDAT selection; must remain byte-identical.
        int feat=symbols+6*stride;Text(b,feat,"@feat.00");U32(b,feat+8,0x800);U16(b,feat+12,65535);
        if(big)U16(b,feat+14,65535);b[feat+storage]=3;
        U32(b,symbols+7*stride,(uint)(4+strings.Length));Text(b,symbols+7*stride+4,strings);
        return b;
    }
    public static byte[] Archive(string[] names, byte[][] contents) {
        using(var stream=new System.IO.MemoryStream()) {
            byte[] magic=Encoding.ASCII.GetBytes("!<arch>\n");stream.Write(magic,0,magic.Length);
            for(int i=0;i<names.Length;i++) {
                string header=(names[i]+"/").PadRight(16)+"0".PadRight(12)+"0".PadRight(6)+"0".PadRight(6)+
                    "644".PadRight(8)+contents[i].Length.ToString().PadRight(10)+"`\n";
                byte[] h=Encoding.ASCII.GetBytes(header);stream.Write(h,0,h.Length);stream.Write(contents[i],0,contents[i].Length);
                if((contents[i].Length&1)!=0)stream.WriteByte(10);
            }
            return stream.ToArray();
        }
    }
}
'@
$passed=0;$failed=0
function Test-Case([string] $Name,[scriptblock] $Body) {
    try { & $Body; $script:passed++; Write-Output "PASS $Name" }
    catch { $script:failed++; Write-Output "FAIL ${Name}: $($_.Exception.Message)" }
}
function Reject([scriptblock] $Body,[string] $Expected) {
    $rejected=$false
    try { & $Body } catch { if($_.Exception.Message -notmatch $Expected){throw};$rejected=$true }
    if(-not $rejected){throw 'Invalid candidate accepted'}
}
$inputPath=Join-Path $WorkDirectory 'input.obj'
[IO.File]::WriteAllBytes($inputPath,[WgcCoffFixture]::Object($false))
$index=0
function New-Candidate {
    $script:index++
    $output=Join-Path $WorkDirectory "candidate-$script:index"
    $null=[WgcCoffNamespace]::Build(@($inputPath),$output)
    return $output
}
Test-Case standard-coff {
    $output=New-Candidate
    $null=[WgcCoffNamespace]::Audit(@($inputPath),$output)
    $obj=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes((Join-Path $output 'g00_m0000.obj')))
    foreach($name in @('wgc_private_sys_now','wgc_private_vendor_fn','__security_check_cookie','@feat.00')) {
        if($name -cnotin $obj.Symbols.Name){throw "Missing $name"}
    }
    if(@($obj.Symbols | Where-Object Name -ceq 'wgc_private_vendor_fn').Count -ne 2){throw 'Definition/reference mismatch'}
}
Test-Case bigobj {
    $path=Join-Path $WorkDirectory 'big.obj';[IO.File]::WriteAllBytes($path,[WgcCoffFixture]::Object($true))
    $null=[WgcCoffNamespace]::Build(@($path),(Join-Path $WorkDirectory 'big'))
}
Test-Case mapping-omission {
    $output=New-Candidate
    $map=Join-Path $output 'symbols.map';[IO.File]::WriteAllText($map,([IO.File]::ReadAllText($map) -replace '(?m)^vendor_fn .*\n',''))
    Reject { [WgcCoffNamespace]::Audit(@($inputPath),$output) } 'mapping is incomplete'
}
Test-Case mapping-addition {
    $output=New-Candidate
    [IO.File]::AppendAllText((Join-Path $output 'symbols.map'),"unowned wgc_private_unowned`n")
    Reject { [WgcCoffNamespace]::Audit(@($inputPath),$output) } 'mapping is incomplete'
}
Test-Case consumer-references {
    $output=New-Candidate
    $members=[WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$true)
    $null=[WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$false)
    if($members[0].References -ne 1 -or $members[0].Definitions -ne 2){throw 'Consumer namespace mismatch'}
    $path=Join-Path $output "consumers/$($members[0].Output)"
    [IO.File]::WriteAllBytes($path,[IO.File]::ReadAllBytes($inputPath))
    Reject { [WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$false) } 'consumer bytes/metadata differ'
}
Test-Case crt-wrapper-and-public-definition {
    $vendorBytes=[WgcCoffFixture]::Object($false)
    $vendorObject=[WgcCoffNamespace+ObjectFile]::new($vendorBytes)
    [Text.Encoding]::ASCII.GetBytes('vsnprintf').CopyTo($vendorBytes,$vendorObject.Strings+12)
    $vendor=Join-Path $WorkDirectory 'crt-vendor.obj';[IO.File]::WriteAllBytes($vendor,$vendorBytes)
    $consumerBytes=[byte[]]$vendorBytes.Clone()
    [Text.Encoding]::ASCII.GetBytes('api_now').CopyTo($consumerBytes,$vendorObject.Strings+4)
    $consumer=Join-Path $WorkDirectory 'crt-consumer.obj';[IO.File]::WriteAllBytes($consumer,$consumerBytes)
    $output=Join-Path $WorkDirectory 'crt-consumer'
    $null=[WgcCoffNamespace]::Build(@($vendor),$output)
    $members=[WgcCoffNamespace]::Consumers(@($vendor),@($consumer),$output,$true)
    $object=[WgcCoffNamespace+ObjectFile]::new([IO.File]::ReadAllBytes((Join-Path $output "consumers/$($members[0].Output)")))
    foreach($name in @('api_now','wgc_private_vsnprintf','__security_check_cookie')) {
        if($name -cnotin $object.Symbols.Name){throw "Missing $name"}
    }
    if('vsnprintf' -cin $object.Symbols.Name -or (Test-Path -LiteralPath (Join-Path $output 'vendor_prefix.h'))){throw 'CRT wrapper/macro regression'}
}
foreach($mutation in @(
    @{name='machine';offset=0},@{name='comdat-selection';offset=438},
    @{name='section';offset=56},@{name='relocation';offset=217},
    @{name='guard-function-index';offset=210},@{name='crt-directive';offset=150},
    @{name='symbol-name';offset=218})) {
    Test-Case "reject-$($mutation.name)" {
        $output=New-Candidate;$path=Join-Path $output 'g00_m0000.obj'
        $bytes=[IO.File]::ReadAllBytes($path)
        # Locations derive from the fixture, avoiding opaque compiler offsets.
        $obj=[WgcCoffNamespace+ObjectFile]::new($bytes)
        $offset=switch($mutation.name) {
            'comdat-selection' { $obj.Symbols[4].Offset+18+14 }
            'relocation' { [BitConverter]::ToUInt32($bytes,44)+4 }
            'guard-function-index' { [BitConverter]::ToUInt32($bytes,120) }
            'symbol-name' { $obj.Symbols[0].Offset+4 }
            default { $mutation.offset }
        }
        $bytes[$offset]=$bytes[$offset] -bxor 1;[IO.File]::WriteAllBytes($path,$bytes)
        Reject { [WgcCoffNamespace]::Audit(@($inputPath),$output) } 'object bytes/metadata differ'
    }
}
Test-Case missing-object {
    $output=New-Candidate;Remove-Item -LiteralPath (Join-Path $output 'g00_m0000.obj')
    Reject { [WgcCoffNamespace]::Audit(@($inputPath),$output) } 'unexpected/missing object'
}
Test-Case extra-object {
    $output=New-Candidate;Copy-Item -LiteralPath $inputPath -Destination (Join-Path $output 'extra.obj')
    Reject { [WgcCoffNamespace]::Audit(@($inputPath),$output) } 'unexpected/missing object'
}
Test-Case reject-wrong-input-machine {
    $bytes=[WgcCoffFixture]::Object($false);$bytes[0]=0x4c;$bytes[1]=0x01
    Reject { [WgcCoffNamespace+ObjectFile]::new($bytes) } 'expected ordinary x64'
}
Test-Case reject-truncated-input {
    Reject { [WgcCoffNamespace+ObjectFile]::new([byte[]]@(1,2,3)) } 'short COFF'
}
Test-Case reject-unsupported-directive {
    $bytes=[WgcCoffFixture]::Object($false)
    [Text.Encoding]::ASCII.GetBytes('/INCLUDE:vendor_fn').CopyTo($bytes,144)
    Reject { [WgcCoffNamespace+ObjectFile]::new($bytes) } 'symbol-bearing linker directive'
}
foreach($directive in @('/alternatename:__isa_available=__isa_available_defaultX',
    'X/alternatename:__isa_available=__isa_available_default')) {
    Test-Case "reject-isa-lookalike-$directive" {
        $bytes=[WgcCoffFixture]::Object($false)
        [Text.Encoding]::ASCII.GetBytes($directive.PadRight(65)).CopyTo($bytes,144)
        Reject { [WgcCoffNamespace+ObjectFile]::new($bytes) } 'symbol-bearing linker directive'
    }
}
Test-Case reject-reused-output {
    $output=New-Candidate
    Reject { [WgcCoffNamespace]::Build(@($inputPath),$output) } 'output directory must be new'
}
foreach($kind in @('valid','missing','duplicate-member','mutated-member','wrong-machine','nested-archive','raw-vendor','duplicate-input')) {
    Test-Case "flat-$kind" {
        $output=New-Candidate
        $consumer=[WgcCoffNamespace]::Consumers(@($inputPath),@($inputPath),$output,$true)
        $vendor=Join-Path $output 'g00_m0000.obj'
        $adapter=Join-Path $output "consumers/$($consumer[0].Output)"
        $names=@('g00_m0000.obj',$consumer[0].Output)
        $data=@([IO.File]::ReadAllBytes($vendor),[IO.File]::ReadAllBytes($adapter))
        $expected=@($vendor,$adapter)
        switch($kind) {
            'missing' {$names=@($names[0]);$data=@($data[0])}
            'duplicate-member' {$names[1]=$names[0]}
            'mutated-member' {$data[0][140]=$data[0][140] -bxor 1}
            'wrong-machine' {$data[0][0]=0x4c;$data[0][1]=0x01}
            'nested-archive' {$data[0]=[Text.Encoding]::ASCII.GetBytes("!<arch>`n")}
            'raw-vendor' {$data[0]=[IO.File]::ReadAllBytes($inputPath)}
            'duplicate-input' {$expected=@($vendor,$vendor)}
        }
        $archive=Join-Path $output 'flat.lib'
        [IO.File]::WriteAllBytes($archive,[WgcCoffFixture]::Archive($names,$data))
        if($kind -eq 'valid') {$null=[WgcCoffNamespace]::AuditFlat($archive,$expected)}
        else {Reject { [WgcCoffNamespace]::AuditFlat($archive,$expected) } 'WGC_COFF:'}
    }
}
foreach($library in $SodiumLibraries) {
    Test-Case "retained-sodium-$([IO.Path]::GetFileName((Split-Path $library)))" {
        $script:index++;$output=Join-Path $WorkDirectory "sodium-$script:index"
        $members=[WgcCoffNamespace]::Build(@($library,$inputPath),$output)
        if($members.Count -lt 100){throw 'Expected complete locked sodium archive'}
        $members | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $output 'inventory.json')
        if([IO.File]::ReadAllText((Join-Path $output 'symbols.map')) -notmatch '(?m)^sodium_init wgc_private_sodium_init$') {throw 'Missing sodium_init'}
        Write-Output "RETAINED members=$($members.Count) definitions=$(($members.Definitions|Measure-Object -Sum).Sum) references=$(($members.References|Measure-Object -Sum).Sum)"
    }
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
