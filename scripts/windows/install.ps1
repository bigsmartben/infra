#Requires -RunAsAdministrator
# Windows PowerShell 5.1. Run only from the reviewed owner checkout.
param([string]$Inventory = "$PSScriptRoot\..\..\inventory\assets.json", [switch]$Upgrade)
. "$PSScriptRoot\common.ps1"
$a=Read-Inventory $Inventory
$nodes=@($a.windows.PSObject.Properties.Name | Where-Object { $a.devices.$_.hostname -eq $env:COMPUTERNAME })
if ($nodes.Count -ne 1) { throw 'Unknown or ambiguous machine' }
$me=Get-ProfileRecord $a $nodes[0]
Assert-Network $me $null
$owner=[Security.Principal.WindowsIdentity]::GetCurrent()
$client="$HOME\.ssh\$($me.folder)\id_ed25519.pub"
if ((Get-PublicKey $client) -cne $me.clientKey -or (Get-PublicKey 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub') -cne $me.hostKey) { throw 'Key mismatch' }
$runnerRecord=$a.runners.('infra-'+$me.id)
$service=if ($runnerRecord -and $runnerRecord.service) { $runnerRecord.service } else { 'actions.runner.@SLUG@.infra-'+$me.id }
$svc=Get-CimInstance Win32_Service | Where-Object Name -eq $service
if (!$svc -or $svc.StartName -notin 'NT AUTHORITY\NetworkService','NT AUTHORITY\Network Service' -or $svc.StartMode -ne 'Auto') { throw 'Check service' }
$sid=([Security.Principal.NTAccount]::new('NT SERVICE',$service)).Translate([Security.Principal.SecurityIdentifier]).Value
if ((Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$service").ServiceSidType -ne 1) { throw 'Enable the runner service SID first' }
$files='common.ps1','owner.ps1','approve.ps1','job.ps1'
$tasks='Check','Review','Self'
$bridgeDir="$root\bridge"
$bridgeTaskName='DevInfra-@REPO_ID@-Bridge'
function Find-OwnerPython {
    $candidates=@(
        "C:\Users\$($me.user)\.local\bin\python.exe",
        "$HOME\.local\bin\python.exe"
    )
    foreach ($base in @("C:\Users\$($me.user)\AppData\Local\Programs\Python", "$env:ProgramFiles")) {
        if ($base -and (Test-Path -LiteralPath $base)) {
            $candidates += @(Get-ChildItem -LiteralPath $base -Directory -Filter 'Python*' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'python.exe' })
        }
    }
    foreach ($cand in $candidates) {
        if ($cand -and $cand -notlike '*\WindowsApps\*' -and (Test-Path -LiteralPath $cand)) {
            return $cand
        }
    }
    $cmd = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    throw 'Owner Python 3.11+ not found'
}
function Install-Bridge($principal, $scheduler, $ownerUser, $runnerSid) {
    if (!(Test-Path -LiteralPath $bridgeDir)) {
        $null = New-Item -ItemType Directory -Path $bridgeDir
    }
    Copy-Item -LiteralPath "$PSScriptRoot\bridge-owner.py" -Destination "$bridgeDir\bridge-owner.py" -Force
    foreach ($sub in 'in','out') {
        $subPath = "$bridgeDir\$sub"
        if (!(Test-Path -LiteralPath $subPath)) {
            $null = New-Item -ItemType Directory -Path $subPath
        }
        $acl = Get-Acl -LiteralPath $subPath
        $writer = if ($sub -eq 'in') { [Security.Principal.SecurityIdentifier]::new($runnerSid) } else { $ownerUser }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($writer,'Modify','ContainerInherit,ObjectInherit','None','Allow'))
        if ($sub -eq 'out') {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($runnerSid),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
        } else {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerUser,'Modify','ContainerInherit,ObjectInherit','None','Allow'))
        }
        Set-Acl -LiteralPath $subPath -AclObject $acl
    }
    foreach ($file in 'request','result') {
        $fPath = "$bridgeDir\$file.json"
        if (!(Test-Path -LiteralPath $fPath)) { $null = New-Item -ItemType File -Path $fPath }
        $writer = if ($file -eq 'request') { [Security.Principal.SecurityIdentifier]::new($runnerSid) } else { $ownerUser }
        $acl = Get-Acl -LiteralPath $fPath
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($writer,'Write','Allow'))
        Set-Acl -LiteralPath $fPath -AclObject $acl
    }
    $py = Find-OwnerPython
    $cmd = "& '$py' -I '$bridgeDir\bridge-owner.py'; exit `$LASTEXITCODE"
    $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -WorkingDirectory $bridgeDir -Argument (
        '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $cmd + '"')
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 60)
    $existingBridge = Get-ScheduledTask -TaskName $bridgeTaskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($existingBridge) { Unregister-ScheduledTask -TaskName $bridgeTaskName -TaskPath '\' -Confirm:$false }
    Register-ScheduledTask -TaskName $bridgeTaskName -Principal $principal -Action $action -Settings $settings -Description 'DevInfra generic lifecycle bridge (on demand only)' | Out-Null
    $scheduler.GetFolder('\').GetTask($bridgeTaskName).SetSecurityDescriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$runnerSid)",0)
    $legacyClient = Get-ScheduledTask -TaskName 'DevInfra-@REPO_ID@-Client' -TaskPath '\' -ErrorAction SilentlyContinue
    if ($legacyClient -and $legacyClient.State -ne 'Disabled') {
        Disable-ScheduledTask -InputObject $legacyClient | Out-Null
    }
}
# Preserve only previously verified, locally authorized links. New links always require approval.
$pins=@()
$auth=[IO.File]::ReadAllText("C:\ProgramData\ssh\$($me.auth)")
foreach ($id in $a.windows.PSObject.Properties.Name) {
    if ($id -eq $me.id -or $a.windows.$id.trust -cne 'authorized' -or $a.windows.($me.id).blocked_from.$id -or
        ($a.devices.$id.status -and $a.devices.$id.status -ne 'active')) { continue }
    $incoming=@($a.connections.PSObject.Properties.Value | Where-Object {
        $_.from -eq $id -and $_.to -eq $me.id -and $_.route -eq 'tailscale' -and $_.status -ne 'revoked'
    })
    if (!$incoming.Count) { continue }
    $peer=Get-ProfileRecord $a $id
    if ($peer.fingerprint -cnotin $incoming.client_fingerprint -or !($auth -split '\r?\n' | Where-Object {
        $_.StartsWith('from="'+$peer.ip+'"') -and $_.Contains(' '+$peer.clientKey)
    })) { throw 'Check existing authorization' }
    $pins+=$peer
}
if (Test-Path -LiteralPath $root) {
    if (((Read-Record "$root\self.json") | ConvertTo-Json -Compress) -cne ($me | ConvertTo-Json -Compress)) { throw 'Unexpected device record' }
    $principal=New-ScheduledTaskPrincipal -UserId $owner.Name -LogonType Interactive -RunLevel Limited
    $scheduler=New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    foreach ($mode in $tasks) {
        $name="DevInfra-@REPO_ID@-$mode"
        $t=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
        if (!$t -and $Upgrade) {
            $action=New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File $root\owner.ps1 -Mode $mode" -WorkingDirectory $root
            $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
            Register-ScheduledTask -TaskName $name -Principal $principal -Action $action -Settings $settings -Description "DevInfra SSH $mode (on demand only)" | Out-Null
            $scheduler.GetFolder('\').GetTask($name).SetSecurityDescriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$sid)",0)
            continue
        }
        if (!$t -or $t.State -eq 'Disabled' -or $t.Principal.LogonType -ne 'Interactive' -or $t.Principal.RunLevel -ne 'Limited' -or
            $t.Actions.Arguments -notlike "*-File $root\owner.ps1 -Mode $mode") { throw 'Unexpected task' }
    }
    if ($Upgrade) {
        foreach ($file in $files) { Copy-Item -LiteralPath "$PSScriptRoot\$file" -Destination $root -Force }
        Save-Record "$root\service.json" @{name=$service}
        foreach ($peer in $pins) { Save-Record "$root\peers\$($peer.id).json" $peer }
        Install-Bridge $principal $scheduler $owner.User $sid
        Write-Output 'Upgraded'
        return
    }
    foreach ($file in $files) {
        if ((Get-FileHash "$root\$file").Hash -ne (Get-FileHash "$PSScriptRoot\$file").Hash) { throw 'Review existing helper version' }
    }
    Write-Output 'Already installed'
    return
}
foreach ($mode in $tasks) {
    if (Get-ScheduledTask -TaskName "DevInfra-@REPO_ID@-$mode" -ErrorAction SilentlyContinue) { throw 'Task name occupied' }
}
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$($owner.User.Value))(A;OICI;FRFX;;;$sid)")
$null=[IO.Directory]::CreateDirectory($root,$acl)
$null=New-Item -ItemType Directory -Path "$root\peers"
foreach ($file in $files) { Copy-Item -LiteralPath "$PSScriptRoot\$file" -Destination $root }
Save-Record "$root\self.json" $me
Save-Record "$root\service.json" @{name=$service}
foreach ($peer in $pins) { Save-Record "$root\peers\$($peer.id).json" $peer }
foreach ($file in 'request','result','proposal') {
    $writer=if ($file -eq 'request') { [Security.Principal.SecurityIdentifier]::new($sid) } else { $owner.User }
    $item=New-Item -ItemType File -Path "$root\$file.json"
    $access=Get-Acl -LiteralPath $item.FullName
    $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($writer,'Write','Allow'))
    Set-Acl -LiteralPath $item.FullName -AclObject $access
}
$principal=New-ScheduledTaskPrincipal -UserId $owner.Name -LogonType Interactive -RunLevel Limited
$scheduler=New-Object -ComObject Schedule.Service
$scheduler.Connect()
foreach ($mode in $tasks) {
    $name="DevInfra-@REPO_ID@-$mode"
    $action=New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File $root\owner.ps1 -Mode $mode" -WorkingDirectory $root
    $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $name -Principal $principal -Action $action -Settings $settings -Description "DevInfra SSH $mode (on demand only)" | Out-Null
    $scheduler.GetFolder('\').GetTask($name).SetSecurityDescriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$sid)",0)
}
Install-Bridge $principal $scheduler $owner.User $sid
Write-Output 'Installed'
