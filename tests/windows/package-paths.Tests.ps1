# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffPackage.cs')
Add-Type -Path (Join-Path $PSScriptRoot '../../cmake/windows/CoffNamespace.cs')
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
public static class WgcPackageFixture {
    static void U16(byte[] b,int p,ushort value){BitConverter.GetBytes(value).CopyTo(b,p);}
    static void U32(byte[] b,int p,uint value){BitConverter.GetBytes(value).CopyTo(b,p);}
    static byte[] Record(ushort kind,byte[] payload) {
        int size=(payload.Length+4+3)&~3;byte[] b=new byte[size];
        U16(b,0,(ushort)(size-2));U16(b,2,kind);payload.CopyTo(b,4);return b;
    }
    public static byte[] Object(string root,string kind) {
        byte[] path=Encoding.ASCII.GetBytes(root+"\\fixture.cpp\0");
        byte[] text=kind=="runtimewide"?Encoding.Unicode.GetBytes(root+"\\fixture.cpp\0"):new byte[]{0xc3};
        byte[] s=new byte[4], t=new byte[4];U32(s,0,4);U32(t,0,4);
        if(kind=="typeserver") {
            byte[] payload=new byte[20+path.Length];path.CopyTo(payload,20);
            byte[] record=Record(0x1515,payload);t=new byte[4+record.Length];U32(t,0,4);record.CopyTo(t,4);
        } else {
            uint subsection=0xf1;byte[] payload;
            if(kind=="stringtable"){subsection=0xf3;payload=path;}
            else if(kind=="objname"){byte[] field=new byte[4+path.Length];path.CopyTo(field,4);payload=Record(0x1101,field);}
            else {byte[] field=new byte[1+4+path.Length];Encoding.ASCII.GetBytes("cwd\0").CopyTo(field,1);path.CopyTo(field,5);payload=Record(0x113d,field);}
            int size=(12+payload.Length+3)&~3;s=new byte[size];U32(s,0,4);U32(s,4,subsection);U32(s,8,(uint)payload.Length);payload.CopyTo(s,12);
        }
        int start=140, symbols=start+text.Length+s.Length+t.Length;
        byte[] b=new byte[symbols+18+4];U16(b,0,0x8664);U16(b,2,3);U32(b,8,(uint)symbols);U32(b,12,1);
        string[] names={kind=="runtimewide"?".data":".text",".debug$S",".debug$T"};byte[][] data={text,s,t};int offset=start;
        for(int i=0;i<3;i++) {
            int p=20+40*i;Encoding.ASCII.GetBytes(names[i]).CopyTo(b,p);U32(b,p+16,(uint)data[i].Length);U32(b,p+20,(uint)offset);
            U32(b,p+36,i==0?0x60500020u:0x42300040u);data[i].CopyTo(b,offset);offset+=data[i].Length;
        }
        Encoding.ASCII.GetBytes("fixture").CopyTo(b,symbols);U16(b,symbols+12,1);b[symbols+16]=2;U32(b,symbols+18,4);return b;
    }
}
'@
$passed=0;$failed=0
function Test-Case([string]$Name,[scriptblock]$Body) {
    try {& $Body;$script:passed++;Write-Output "PASS $Name"}
    catch {$script:failed++;Write-Output "FAIL ${Name}: $($_.Exception.Message)"}
}
foreach($configuration in @('Debug','Release')) {
    $root="C:\producer with spaces\$configuration"
    $observed=if($configuration -eq 'Debug'){$root.ToLowerInvariant()}else{$root.Replace('\','/')}
    foreach($kind in @('stringtable','objname','envblock','typeserver')) {
        Test-Case "$configuration-$kind" {
            $original=[WgcPackageFixture]::Object($observed,$kind)
            $null=[WgcCoffNamespace+ObjectFile]::new($original)
            $mapped=[WgcCoffPackage]::Map($original,@($root))
            if([WgcCoffPackage]::Audit($original,$mapped,@($root)) -le 0){throw 'Expected mapped path bytes'}
            [WgcCoffPackage]::NoPersonalPaths($mapped,@($root))
            $null=[WgcCoffNamespace+ObjectFile]::new($mapped)
            if($mapped.Length -ne $original.Length -or $mapped[140] -ne 0xc3){throw 'Executable bytes changed'}
        }
    }
    foreach($control in @('code','symbol','size','mapped-path','signature','overlap','unrecognized-path','wide-path','runtime-wide','personal-path','system-temp','custom-temp')) {
        Test-Case "$configuration-reject-$control" {
            $original=[WgcPackageFixture]::Object($observed,'objname')
            $mapped=[WgcCoffPackage]::Map($original,@($root))
            switch($control) {
                code {$mapped[140]=0x90}
                symbol {$mapped[$mapped.Length-6]=3}
                size {$mapped=$mapped[0..($mapped.Length-2)]}
                mapped-path {$span=[WgcCoffPackage]::Allowed($original,@($root))[0];$mapped[$span.Start]=88}
                signature {$original[141]=3}
                overlap {[BitConverter]::GetBytes([uint32]141).CopyTo($original,40)}
                unrecognized-path {[BitConverter]::GetBytes([uint16]0x1102).CopyTo($original,141+12+2)}
                wide-path {$mapped=[Text.Encoding]::Unicode.GetBytes($observed)}
                runtime-wide {$original=[WgcPackageFixture]::Object($observed,'runtimewide')}
                personal-path {
                    $personal='D:/Users/Unconfigured/AppData/Local/Temp/lnk-controlled.tmp'
                    $mapped=if($configuration -eq 'Debug'){[Text.Encoding]::ASCII.GetBytes($personal)}else{
                        [byte[]](@(0)+[Text.Encoding]::Unicode.GetBytes($personal.Replace('/','\')))
                    }
                }
                system-temp {$mapped=[Text.Encoding]::ASCII.GetBytes('C:\Windows\Temp\lnk-controlled.tmp')}
                custom-temp {$mapped=[Text.Encoding]::Unicode.GetBytes('E:\Custom scratch\lnk-controlled.tmp')}
            }
            $rejected=$false
            try {
                if($control -in @('signature','overlap','unrecognized-path','runtime-wide')){$null=[WgcCoffPackage]::Map($original,@($root))}
                elseif($control -eq 'wide-path'){[WgcCoffPackage]::NoProducerPaths($mapped,@($root))}
                elseif($control -eq 'personal-path'){[WgcCoffPackage]::NoPersonalPaths($mapped,@())}
                elseif($control -eq 'system-temp'){[WgcCoffPackage]::NoPersonalPaths($mapped,@())}
                elseif($control -eq 'custom-temp'){[WgcCoffPackage]::NoPersonalPaths($mapped,@('E:\Custom scratch'))}
                else {$null=[WgcCoffPackage]::Audit($original,$mapped,@($root))}
            } catch {if($_.Exception.Message -notmatch 'WGC_PACKAGE:'){throw};$rejected=$true}
            if(-not $rejected){throw 'Unexpected transformation accepted'}
        }
    }
}
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
