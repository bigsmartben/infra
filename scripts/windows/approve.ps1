#Requires -RunAsAdministrator
param([Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}$')][string]$Digest)
. "$PSScriptRoot\common.ps1"
$me = Read-Record "$root\self.json"
$bytes = [IO.File]::ReadAllBytes("$root\proposal.json")
if ($bytes.Length -gt 4096 -or [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-','') -ne $Digest) { throw 'Proposal changed' }
$p = $utf8.GetString($bytes) | ConvertFrom-Json
Assert-DeviceId $p.id
if ($p.id -eq $me.id -or $p.node -cnotmatch '\An[A-Za-z0-9]+\z' -or $p.ip -notmatch '\A100\.\d{2,3}\.\d{1,3}\.\d{1,3}\z' -or
    ([ipaddress]$p.ip).GetAddressBytes()[1] -notin (64..127) -or $p.user -notmatch '\A[\w.-]{1,32}\z' -or
    $p.machine -notmatch '\A[a-z0-9-]{1,63}\z' -or (Get-KeyFingerprint $p.clientKey) -cne $p.fingerprint -or
    $p.clientKey -ceq $me.clientKey -or $p.hostKey -ceq $me.hostKey) { throw 'Unsafe profile' }
$null=Get-KeyFingerprint $p.hostKey
Assert-Network $me $p
$pin="$root\peers\$($p.id).json"
if (Test-Path -LiteralPath $pin) { throw 'Pin already exists' }
$keys="C:\ProgramData\ssh\$($me.auth)"
if ((Get-Item -LiteralPath $keys -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe keys path' }
if ((Get-PublicKey 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub') -cne $me.hostKey) { throw 'Host key changed' }
$line='from="'+$p.ip+'",restrict '+$p.clientKey+' dev-infra-'+$p.id
$previous=[IO.File]::ReadAllText($keys)
if ($previous.Contains($p.clientKey) -and $line -cnotin ($previous -split '\r?\n')) { throw 'Conflicting key' }
# A separate source-specific rule keeps all previous scopes intact.
$rule='DevInfra-Peer-'+$p.id
$added=$false
if ($me.auth -eq 'dev_infra_authorized_keys') {
    $svc=Get-CimInstance Win32_Service -Filter "Name='sshd'"
    $program=$svc.PathName.Trim('"')
    if (!(Test-Path -LiteralPath $program -PathType Leaf) -or $program -notlike '*\sshd.exe') { throw 'Check server executable' }
    if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) { throw 'Conflicting firewall rule' }
    $null=New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -Program $program -InterfaceAlias Tailscale -Protocol TCP -LocalAddress $me.ip -LocalPort 22 -RemoteAddress $p.ip
    $added=$true
}
try {
    if (!$previous.Contains($p.clientKey)) {
        [IO.File]::AppendAllText($keys, [Environment]::NewLine+$line+[Environment]::NewLine, $utf8)
    }
    Save-Record $pin $p
} catch {
    if ($added) { Remove-NetFirewallRule -Name $rule }
    $updated=[IO.File]::ReadAllText($keys)
    if ($updated -ceq ($previous+[Environment]::NewLine+$line+[Environment]::NewLine)) {
        [IO.File]::WriteAllText($keys,$previous,$utf8)
    }
    throw
}
