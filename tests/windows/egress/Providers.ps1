# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
function Assert-OwnedEtwProviders([string]$Report) {
    $expected=[ordered]@{
        'Microsoft-Windows-Winsock-Sockets'='bde46aea-2357-51fe-7367-d5296f530bd1'
        'Microsoft-Windows-Winsock-NameResolution'='55404e71-4db9-4deb-a5f5-8f86e46dde56'
        'Microsoft-Windows-DNS-Client'='1c95126e-7eea-49a9-a3fe-a378b03ddb4d'
    }
    $rows=@(foreach($name in $expected.Keys){
        $provider=Get-WinEvent -ListProvider $name -ErrorAction Stop
        if($provider.Id.ToString() -cne $expected[$name]){throw "Installed provider GUID mismatch: $name"}
        [pscustomobject]@{name=$name;guid=$provider.Id.ToString();events=@($provider.Events|ForEach-Object {
            [pscustomobject]@{id=$_.Id;version=$_.Version;template=$_.Template}
        })}
    })
    $rows|ConvertTo-Json -Depth 6|Set-Content $Report
}
