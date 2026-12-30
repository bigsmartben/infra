# The runner has no personal credentials. Output only checked fields.
. "$PSScriptRoot\common.ps1"
$me=Read-Record "$root\self.json"
Assert-DeviceId $env:TARGET
$label="infra-$env:TARGET"
$svcName=if (Test-Path -LiteralPath "$root\service.json") { (Read-Record "$root\service.json").name } else { "actions.runner.@SLUG@.$label" }
$svc=Get-Service $svcName
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=[Security.Principal.NTAccount]::new('NT SERVICE',$svc.Name).Translate([Security.Principal.SecurityIdentifier])
if ($identity.User.Value -ne 'S-1-5-20' -or $identity.Groups -notcontains $sid -or
    $me.id -cne $env:TARGET -or $env:RUNNER_NAME -cne $label -or $me.machine -ne $env:COMPUTERNAME -or
    (Get-Process -Id $PID).SessionId -ne 0 -or $svc.Status -ne 'Running' -or $svc.StartType -ne 'Automatic') {
    throw 'Wrong runner, machine or service identity'
}
$result=[ordered]@{target=$me.id;machine=$me.machine;runner=$label;session=0;service='NetworkService'
    run=$env:GITHUB_RUN_ID;commit=$env:GITHUB_SHA;operation=$env:OPERATION;node=$me.node}
if ($env:OPERATION -cne 'inspect') {
    $id=if ($env:OPERATION -ceq 'self') { $me.id } else { $env:PEER }
    Assert-DeviceId $id
    if (($id -eq $me.id) -ne ($env:OPERATION -ceq 'self') -or $env:OPERATION -cnotin 'review','check','self') { throw 'Unexpected request' }
    $mode=if ($env:OPERATION -ceq 'review') {'Review'} elseif ($env:OPERATION -ceq 'self') {'Self'} else {'Check'}
    $scheduler=New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $folder=$scheduler.GetFolder('\')
    foreach ($taskMode in 'Review','Check','Self') {
        if ($folder.GetTask("DevInfra-@REPO_ID@-$taskMode").State -ne 3) { throw 'Task busy or unavailable' }
    }
    $task=$folder.GetTask("DevInfra-@REPO_ID@-$mode")
    $nonce=[guid]::NewGuid().ToString('N')
    Save-Record "$root\request.json" @{peer=$id;nonce=$nonce;mode=$mode;sha=$env:GITHUB_SHA}
    $null=$task.Run($null)
    $limit=[DateTime]::UtcNow.AddMinutes(5)
    do {
        Start-Sleep -Milliseconds 500
        if ([DateTime]::UtcNow -gt $limit) { throw 'Task timed out' }
    } while ($task.State -in 2,4)
    $r=Read-Record "$root\result.json"
    if ($r.nonce -cne $nonce) { throw 'Missing fresh result. Check user login.' }
    if ($r.state -ne 'ok' -or $task.LastTaskResult -ne 0) {
        if ($r.state -cmatch '\A[a-z_]{1,32}\z') { throw ('Onboarding stage: '+$r.state) }
        throw 'Device check failed'
    }
    $peer=if ($mode -eq 'Self') { $me }
    elseif (Test-Path -LiteralPath "$root\peers\$id.json") { Read-Record "$root\peers\$id.json" }
    elseif ($mode -eq 'Check') {
        # An outbound-only check can use the destination pin verified by the owner against private main.
        $r.destination
    } else { throw 'No authorized peer' }
    if ($r.user -ne $me.user -or $r.machine -ne $me.machine -or $r.node -cne $me.node -or
        $peer.id -cne $id -or $r.remote -cne $peer.node -or $r.peer -cne $peer.id -or $r.fingerprint -cne $me.fingerprint -or
        $r.hostFingerprint -cne (Get-KeyFingerprint $peer.hostKey) -or
        ($mode -eq 'Check' -and $r.hostname -ne $peer.machine)) { throw 'Wrong identity or peer' }
    if ($mode -ne 'Self') { $result.peer=$id }
    $result.owner=$me.user
    $result.hostFingerprint=$r.hostFingerprint
    $result.fingerprint=$r.fingerprint
    $result.remote=$peer.node
    $result.locked=($r.before -eq 'locked' -and $r.after -eq 'locked')
    if ($mode -eq 'Check') { $result.hostname=$r.hostname }
}
$json=$result | ConvertTo-Json -Compress
$digest=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($utf8.GetBytes($json))).Replace('-','').ToLowerInvariant()
[Console]::OutputEncoding=$utf8
Write-Output "DEVICE $json"
Write-Output "SHA256 $digest"
@('### Device onboarding','',('    '+$json),'',('SHA256 '+$digest)) | Out-File $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
