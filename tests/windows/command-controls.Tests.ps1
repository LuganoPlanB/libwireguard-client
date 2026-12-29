# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string] $WorkDirectory, [string] $Cmake='cmake')
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
Set-StrictMode -Version Latest
$null=New-Item -ItemType Directory -Path $WorkDirectory
$checker=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../cmake/checks/CheckCommands.cmake'))
$passed=0;$failed=0
function Check([string]$Name,[string]$Command,[string]$Extension,[string]$Expected='') {
    $file="C:/fixture/common.$Extension"
    $manifest=Join-Path $WorkDirectory "$Name.cmake"
    "set(WGC_COMPILED_FILES [==[$file]==])`nset(WGC_COMMON_FILES [==[$file]==])" | Set-Content $manifest
    $database=Join-Path $WorkDirectory "$Name.json"
    ConvertTo-Json -InputObject @([pscustomobject]@{file=$file;command=$Command}) | Set-Content $database
    $log=Join-Path $WorkDirectory "$Name.log"
    & $Cmake "-DMANIFEST=$manifest" "-DDATABASE=$database" -P $checker > $log 2>&1
    $code=$LASTEXITCODE
    $text=Get-Content $log -Raw
    $ok=if($Expected){$code -ne 0 -and $text -match $Expected}else{$code -eq 0 -and $text -match '1 build commands'}
    if($ok){$script:passed++;Write-Output "PASS $Name"}
    else {$script:failed++;Write-Output "FAIL $Name exit=$code expected=$Expected log=$log"}
}
Check gcc-c 'cc -std=c17 -c common.c' c
Check gcc-cpp 'c++ -std=c++20 -c common.cpp' cpp
Check msvc-dash-c '"C:\Program Files\cl.exe" -std:c17 -TC -c common.c' c
Check msvc-dash-cpp 'cl.exe -std:c++20 -TP -c common.cpp' cpp
Check msvc-slash-c 'cl.exe /std:c17 /TC /c common.c' c
Check msvc-slash-cpp 'cl.exe /std:c++20 /TP /c common.cpp' cpp
Check cmake-definitions 'cl.exe -DWIN32 -D_WINDOWS -std:c++20 -TP -c common.cpp' cpp
Check missing-standard 'cl.exe /TP /c common.cpp' cpp 'Wrong language standard'
Check wrong-standard 'cl.exe -std:c11 /c common.c' c 'Wrong language standard'
Check mixed-standard 'cl.exe /std:c++20 -std:c++17 /c common.cpp' cpp 'Wrong language standard'
Check duplicate-standard 'cl.exe /std:c++20 -std:c++20 /c common.cpp' cpp 'Wrong language standard'
Check mixed-grammar 'cl.exe -std=c++20 /std:c++20 /c common.cpp' cpp 'Wrong language standard'
Check gcc-override 'cc -std=c++20 -x c common.cpp' cpp 'Language override'
Check gcc-packed-override 'cc -std=c++20 -xc common.cpp' cpp 'Language override'
Check msvc-file-override 'cl.exe -std:c++20 /Tcother.c /c common.cpp' cpp 'Language override'
Check msvc-split-override 'cl.exe -std:c++20 -Tp other.cpp /c common.cpp' cpp 'Language override'
Check msvc-wrong-global 'cl.exe -std:c++20 /TC /c common.cpp' cpp 'Language override'
foreach($definition in @('_GNU_SOURCE','_POSIX_C_SOURCE=200809L','WGC_NATIVE_BACKEND_WINDOWS=1','WGC_VENDOR_TEST=1','_WIN32_WINNT=0x0602','SODIUM_STATIC')) {
    foreach($prefix in @('/D','-D')) {foreach($split in @($false,$true)) {
        $argument=if($split){"$prefix `"$definition`""}else{"$prefix$definition"}
        $name="definition-$($definition.Split('=')[0])-$($prefix[0])-$split"
        # Slash cannot be a filename component, so use a stable neutral label.
        $name=$name.Replace('/','slash')
        Check $name "cl.exe -std:c++20 $argument /c common.cpp" cpp 'Native/vendor compiler definition leaked'
    }}
}
Check missing-definition-operand 'cl.exe -std:c++20 /c common.cpp /D' cpp 'Missing compiler definition operand'
Write-Output "RESULT executed=$($passed+$failed) passed=$passed failed=$failed skipped=0"
if($failed){exit 1}
