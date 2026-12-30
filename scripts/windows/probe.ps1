. "$PSScriptRoot\common.ps1"
$owner=[Security.Principal.WindowsIdentity]::GetCurrent()
$inventory=Read-Inventory "$PSScriptRoot\..\..\inventory\assets.json"
$previous=@($inventory.runners.PSObject.Properties.Value | Where-Object {
    $_.helper_hashes -and $inventory.devices.($_.device).hostname -eq $env:COMPUTERNAME
})
if ($previous.Count -gt 1) { throw 'Ambiguous service history' }
$services=@(Get-CimInstance Win32_Service | Where-Object {
    $_.Name -like 'actions.runner.@SLUG@.*' -or ($previous.Count -eq 1 -and $_.Name -eq $previous[0].service)
})
$serviceData=@(foreach ($svc in $services) {
    $reg=Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)"
    $listener=@(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($svc.ProcessId)" | Where-Object Name -eq 'Runner.Listener.exe')
    [ordered]@{name=$svc.Name;account=$svc.StartName;state=$svc.State;auto=$svc.StartMode -eq 'Auto'
        delayed=$reg.DelayedAutoStart -eq 1;sid=$reg.ServiceSidType -eq 1
        background=($listener.Count -eq 1 -and $listener[0].SessionId -eq 0)
        directory=(Split-Path (Split-Path $svc.PathName.Trim('"')))}
})
$keys=@()
$agent=Get-Service ssh-agent -ErrorAction SilentlyContinue
if ($agent.Status -eq 'Running') {
    $list=& "$sshBin\ssh-add.exe" -l -E sha256
    $keys=@($list | ForEach-Object { if ($_ -cmatch 'SHA256:[A-Za-z0-9+/]{43}') { $matches[0] } })
}
$hostPath='C:\ProgramData\ssh\ssh_host_ed25519_key.pub'
$hostKey=if (Test-Path -LiteralPath $hostPath) { Get-PublicKey $hostPath }
$installed=(Test-Path -LiteralPath "$root\self.json")
$versionOk=$installed
if ($installed) {
    foreach ($file in 'common.ps1','job.ps1','owner.ps1','approve.ps1') {
        $expected=(Get-FileHash "$PSScriptRoot\$file").Hash
        if (!$expected -or $expected -ne (Get-FileHash "$root\$file").Hash) { $versionOk=$false }
    }
    $bridgeWorker="$root\bridge\bridge-owner.py"
    $bridgeSrc="$PSScriptRoot\bridge-owner.py"
    if (!(Test-Path -LiteralPath $bridgeWorker) -or
        (Get-FileHash $bridgeWorker).Hash -ne (Get-FileHash $bridgeSrc).Hash) { $versionOk=$false }
    $bridgeTask=Get-ScheduledTask -TaskName 'DevInfra-@REPO_ID@-Bridge' -TaskPath '\' -ErrorAction SilentlyContinue
    if (!$bridgeTask -or $bridgeTask.State -eq 'Disabled') { $versionOk=$false }
}
$foregroundRunners=@(Get-CimInstance Win32_Process -Filter "Name='Runner.Listener.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -ne 0 } | ForEach-Object {
        $dir=if ($_.ExecutablePath) { Split-Path (Split-Path $_.ExecutablePath) } else { $null }
        $rName=$null; $rUrl=$null
        if ($dir -and (Test-Path -LiteralPath "$dir\.runner")) {
            try {
                $cfg=Get-Content -LiteralPath "$dir\.runner" -Encoding UTF8 -Raw | ConvertFrom-Json
                if ($cfg.agentName -match '\A[A-Za-z0-9._-]{1,64}\z') { $rName=[string]$cfg.agentName }
                if ($cfg.gitHubUrl -match '\Ahttps://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?\z') {
                    $rUrl=([string]$cfg.gitHubUrl).TrimEnd('/')
                }
            } catch {}
        }
        [ordered]@{pid=[int]$_.ProcessId;session=[int]$_.SessionId;directory=$dir;name=$rName;url=$rUrl}
    })
$runnerPattern='(?i)(^|[\\"\s''])(run\.cmd|Runner\.Listener\.exe)($|[\\"\s''])'
$scheduled=@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $_.State -ne 'Disabled' -and (
        $_.TaskName -like 'DevInfra-infra-*' -or
        @($_.Actions | Where-Object { "$($_.Execute) $($_.Arguments)" -match $runnerPattern }).Count -gt 0
    )
} | ForEach-Object { if ($_.TaskPath -eq '\') { $_.TaskName } else { "$($_.TaskPath)$($_.TaskName)" } })
$regTasks=@(foreach ($scope in @(@{label='HKCU';path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'},
                                 @{label='HKLM';path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'})) {
    if (Test-Path -LiteralPath $scope.path) {
        $key=Get-Item -LiteralPath $scope.path -ErrorAction SilentlyContinue
        if ($key) {
            foreach ($valName in @($key.GetValueNames())) {
                if ([string]$key.GetValue($valName,'') -match $runnerPattern) { "$($scope.label):Run:$valName" }
            }
        }
    }
})
$startupDirs=@([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup')) |
    Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$wsh=$null
$startupItems=@(foreach ($sDir in $startupDirs) {
    foreach ($item in @(Get-ChildItem -LiteralPath $sDir -File -ErrorAction SilentlyContinue)) {
        $hit=$false
        if ($item.Extension -ieq '.lnk') {
            try {
                if (!$wsh) { $wsh=New-Object -ComObject WScript.Shell }
                $sc=$wsh.CreateShortcut($item.FullName)
                if ("$($sc.TargetPath) $($sc.Arguments)" -match $runnerPattern) { $hit=$true }
            } catch {}
        } elseif ($item.Extension -in '.cmd','.bat','.ps1','.vbs' -and $item.Length -le 65536) {
            if ($item.Name -ieq 'run.cmd' -or ([IO.File]::ReadAllText($item.FullName) -match $runnerPattern)) { $hit=$true }
        }
        if ($hit) { "Startup:$($item.Name)" }
    }
})
$loginTasks=@($scheduled + $regTasks + $startupItems | Select-Object -Unique)
$tools=@('git','gh','python','ssh','tailscale','adb','wsl' | Where-Object {
    Get-Command ($_+'.exe') -CommandType Application -ErrorAction SilentlyContinue
})
[Console]::OutputEncoding=$utf8
[ordered]@{hostname=$env:COMPUTERNAME;user=$env:USERNAME;sid=$owner.User.Value;arch=$env:PROCESSOR_ARCHITECTURE
    services=$serviceData;foregroundRunners=$foregroundRunners;loginTasks=$loginTasks;keys=$keys;hostKey=$hostKey
    helper=$installed;versionOk=$versionOk
    sshd=(Get-Service sshd -ErrorAction SilentlyContinue).Status -eq 'Running'
    agent=($agent.Status -eq 'Running' -and $agent.StartType -eq 'Automatic')
    tools=$tools;console=Get-ConsoleState} | ConvertTo-Json -Depth 5 -Compress
