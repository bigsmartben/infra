# On-demand, limited, interactive token. Only the approval task can offer a new pairing.
param([Parameter(Mandatory)][ValidateSet('Review','Check','Self')][string]$Mode)
. "$PSScriptRoot\common.ps1"
$me = Read-Record "$root\self.json"
$q = Read-Record "$root\request.json"
$id = [string]$q.peer
Assert-DeviceId $id
if ($q.nonce -cnotmatch '\A[a-f0-9]{32}\z' -or ($id -eq $me.id) -ne ($Mode -eq 'Self') -or $q.mode -ne $Mode) { exit 10 }
$pin = "$root\peers\$id.json"
$result = [ordered]@{nonce=$q.nonce;machine=$env:COMPUTERNAME;user=$env:USERNAME;peer=$id;state='starting'}
$exitCode = 1
try {
    $result.state = 'session'
    $result.before = Get-ConsoleState
    if ($result.before -eq 'unknown') { throw 'Console unavailable' }
    Assert-Network $me $null
    if ((Get-PublicKey 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub') -cne $me.hostKey) { throw 'Host key changed' }
    $peer = $null
    if ($Mode -eq 'Self') {
        $peer = $me
    } elseif (!(Test-Path -LiteralPath $pin)) {
        if ($Mode -eq 'Review' -and $result.before -ne 'unlocked') {
            $result.state = 'unlock_for_approval'
            throw 'Unlock first'
        }
        $result.state = 'github_login'
        $gh = @("$env:ProgramFiles\GitHub CLI\gh.exe", "$env:LOCALAPPDATA\Programs\GitHub CLI\bin\gh.exe") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$gh -or $q.sha -cnotmatch '\A[a-f0-9]{40}\z') { throw 'Missing GitHub CLI or revision' }
        $env:GH_PROMPT_DISABLED='1'
        $api = 'repositories/@REPO_ID@'
        $head = & $gh api --hostname github.com "$api/commits/main" --jq .sha
        if ($LASTEXITCODE -or $head -cne $q.sha) { throw 'Check private main access' }
        $assets = [pscustomobject]@{devices=@{};tailscale=@{};windows=@{}}
        foreach ($node in @($id,$me.id)) {
            Assert-DeviceId $node
            foreach ($group in 'devices','tailscale','windows') {
                $file = & $gh api --hostname github.com "$api/contents/inventory/$group/$node.json?ref=$head" | ConvertFrom-Json
                if ($LASTEXITCODE) { throw 'Private inventory unavailable' }
                $row = $utf8.GetString([Convert]::FromBase64String($file.content)) | ConvertFrom-Json
                if ($row.schema -ne 3 -or $row.id -cne $node) { throw 'Invalid inventory record' }
                $assets.$group[$node] = $row.data
            }
        }
        $result.state = 'identity'
        $peer = Get-ProfileRecord $assets $id
        $current = Get-ProfileRecord $assets $me.id
        if (($current | ConvertTo-Json -Compress) -cne ($me | ConvertTo-Json -Compress)) { throw 'Local record changed' }
        Assert-Network $me $peer
        $src,$dst=if ($Mode -eq 'Review') { $id,$me.id } else { $me.id,$id }
        if ($assets.windows.$dst.blocked_from.$src -or $assets.windows.$id.trust -cne 'authorized' -or
            $assets.windows.($me.id).trust -cne 'authorized') { throw 'Direction blocked' }
        if ($Mode -eq 'Check') { $result.destination=$peer }
    }
    if ($Mode -eq 'Review' -and !(Test-Path -LiteralPath $pin)) {
        $result.state = 'approval_required'
        Add-Type -AssemblyName System.Windows.Forms
        $message = @(
            "Allow SSH login from $($peer.machine) to $($me.machine) as $($me.user)?"
            "Tailscale: $($peer.ip) / $($peer.node)"
            "Client: $($peer.fingerprint)"
            "Host: $(Get-KeyFingerprint $peer.hostKey)"
            "Private infra main: $head"
            "Only approve a device you are adding now. SSH port forwarding is disabled."
        ) -join [Environment]::NewLine
        if ([Windows.Forms.MessageBox]::Show($message,'DevInfra SSH approval','YesNo','Warning','Button2') -ne 'Yes') {
            $result.state='declined'
            throw 'Declined'
        }
        Save-Record "$root\proposal.json" $peer
        $digest=(Get-FileHash -LiteralPath "$root\proposal.json").Hash
        $p = Start-Process -FilePath "$PSHOME\powershell.exe" -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
            '-NoProfile','-NonInteractive','-ExecutionPolicy','RemoteSigned','-File',"$root\approve.ps1",'-Digest',$digest)
        if ($p.ExitCode) { throw 'Approval failed' }
    }
    $result.state='not_paired'
    if (!$peer -or $Mode -eq 'Review') { $peer = Read-Record $pin }
    if ($peer.id -cne $id) { throw 'Unexpected pin' }
    $result.state='identity'
    if ($Mode -ne 'Self') { Assert-Network $me $peer }
    $result.node=$me.node
    $result.remote=$peer.node
    $result.hostFingerprint=Get-KeyFingerprint $peer.hostKey
    $result.fingerprint=$me.fingerprint
    if ($Mode -in 'Check','Self') {
        $result.state='agent'
        $dir = Join-Path $env:LOCALAPPDATA ('DevInfra-check-'+[guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $dir -ItemType Directory
        $pub = "$dir\only.pub"
        $hosts = "$dir\known_hosts"
        try {
            Set-Content -LiteralPath $pub -Value $me.clientKey -Encoding ascii
            Set-Content -LiteralPath $hosts -Value "$($peer.ip) $($peer.hostKey)" -Encoding ascii
            & "$sshBin\ssh-add.exe" -T $pub
            if ($LASTEXITCODE) { throw 'Agent could not sign' }
            if ($Mode -eq 'Check') {
                $result.state='ssh'
                $reply = & "$sshBin\ssh.exe" -n -T -F NUL -i $pub -o "UserKnownHostsFile=$hosts" -o GlobalKnownHostsFile=none -o BatchMode=yes -o IdentitiesOnly=yes -o ForwardAgent=no -o ClearAllForwardings=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=10 "$($peer.user)@$($peer.ip)" hostname
                if ($LASTEXITCODE -or @($reply).Count -ne 1 -or $reply -ne $peer.machine) { throw 'Wrong peer or SSH failed' }
                $result.hostname=$reply
            }
        } finally {
            Remove-Item -LiteralPath $pub,$hosts -ErrorAction SilentlyContinue
            [IO.Directory]::Delete($dir)
        }
    }
    $result.after = [DeviceSession]::State($env:USERNAME,(Get-Process -Id $PID).SessionId)
    $result.state = 'ok'
    $exitCode = 0
} catch {
    # Report only the failed stage, never exception text from the personal session.
} finally {
    Save-Record "$root\result.json" $result
}
exit $exitCode
