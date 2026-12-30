$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\DevInfra-@REPO_ID@'
$utf8 = [Text.UTF8Encoding]::new($false)
$sshBin = "$env:SystemRoot\System32\OpenSSH"
function Read-Record($file) {
    $item = Get-Item -LiteralPath $file -Force
    if ($item.Length -gt 65536 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe record' }
    [IO.File]::ReadAllText($file, $utf8) | ConvertFrom-Json
}
function Save-Record($file, $data) {
    [IO.File]::WriteAllText($file, ($data | ConvertTo-Json -Depth 6 -Compress), $utf8)
}
function Get-KeyFingerprint([string]$key) {
    if ($key -cnotmatch '\Assh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}\z') { throw 'Invalid public key' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($key.Split(' ')[1]))).TrimEnd('=') }
    finally { $sha.Dispose() }
}
function Get-PublicKey($path) {
    $key = ((Get-Content -LiteralPath $path -Raw).Trim() -split '\s+')[0..1] -join ' '
    $null = Get-KeyFingerprint $key
    $key
}
function Assert-DeviceId([string]$id) {
    if ($id -cnotmatch '\A[a-z][a-z0-9-]{0,39}\z' -or $id -match '^(con|aux|nul|prn|com\d|lpt\d)$') { throw 'Invalid device ID' }
}
function Get-ProfileRecord($assets, [string]$id) {
    Assert-DeviceId $id
    $n = $assets.tailscale.$id
    $p = $assets.windows.$id
    $machine = $assets.devices.$id.hostname
    if (!$p -or $machine -notmatch '\A[a-z0-9-]{1,63}\z' -or $p.user -notmatch '\A[\w.-]{1,32}\z' -or
        $n.address -notmatch '\A100\.(?:[6-9]\d|1[012]\d)\.\d{1,3}\.\d{1,3}\z' -or
        ([ipaddress]$n.address).ToString() -ne $n.address -or ([ipaddress]$n.address).GetAddressBytes()[1] -notin (64..127) -or
        $n.node_id -cnotmatch '\An[A-Za-z0-9]+\z' -or $p.key_folder -cnotmatch '\Adev-infra-[a-z0-9-]+\z' -or
        $p.auth_file -notin 'dev_infra_authorized_keys','administrators_authorized_keys' -or
        (Get-KeyFingerprint $p.host_key) -cne $n.host_fingerprint -or $p.host_key -ceq $p.client_key) { throw 'Invalid device profile' }
    [pscustomobject][ordered]@{id=$id;machine=$machine;node=$n.node_id;ip=$n.address;dns=$n.fqdn;user=$p.user
        hostKey=$p.host_key;clientKey=$p.client_key;fingerprint=(Get-KeyFingerprint $p.client_key)
        folder=$p.key_folder;auth=$p.auth_file}
}
function Assert-Network($me,$peer) {
    $ts = & "$env:ProgramFiles\Tailscale\tailscale.exe" status --json | ConvertFrom-Json
    if ($LASTEXITCODE -or $ts.BackendState -ne 'Running' -or $ts.Self.ID -cne $me.node -or
        $ts.Self.HostName -ne $me.machine -or $me.machine -ne $env:COMPUTERNAME -or $me.user -ne $env:USERNAME -or
        $ts.Self.DNSName.TrimEnd('.') -ne $me.dns -or $me.ip -notin $ts.Self.TailscaleIPs -or
        !$ts.Self.Online -or $ts.Self.Expired -or !$ts.Self.UserID) { throw 'Local identity changed' }
    if ($peer) {
        $nodes = @($ts.Peer.PSObject.Properties.Value | Where-Object ID -CEQ $peer.node)
        if ($nodes.Count -ne 1 -or $nodes[0].UserID -ne $ts.Self.UserID -or $nodes[0].HostName -ne $peer.machine -or
            $nodes[0].DNSName.TrimEnd('.') -ne $peer.dns -or $peer.ip -notin $nodes[0].TailscaleIPs -or
            !$nodes[0].Online -or $nodes[0].Expired) { throw 'Peer offline or identity changed' }
    }
}
function Get-ConsoleState {
    # WTSINFOEX level 1, x64. Only return state for this user's console session.
    if (![Environment]::Is64BitProcess) { return 'unknown' }
    Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public class DeviceSession {
    [DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll")] static extern bool WTSQuerySessionInformationW(IntPtr server,int id,int kind,out IntPtr data,out int len);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr data);
    public static string State(string user,int session) {
        int id=WTSGetActiveConsoleSessionId(); IntPtr ptr; int size;
        if(id<1 || id!=session || !WTSQuerySessionInformationW(IntPtr.Zero,id,25,out ptr,out size)) return "unknown";
        try {
            if(size<200 || Marshal.ReadInt32(ptr,0)!=1 || Marshal.ReadInt32(ptr,8)!=id || Marshal.ReadInt32(ptr,12)!=0) return "unknown";
            if(!String.Equals(Marshal.PtrToStringUni(IntPtr.Add(ptr,86)),user,StringComparison.OrdinalIgnoreCase)) return "unknown";
            int flag=Marshal.ReadInt32(ptr,16); return flag==0?"locked":flag==1?"unlocked":"unknown";
        } finally { WTSFreeMemory(ptr); }
    }}'
    [DeviceSession]::State($env:USERNAME,(Get-Process -Id $PID).SessionId)
}

function Read-Inventory($index) {
    $assets=Get-Content -LiteralPath $index -Encoding UTF8 -Raw | ConvertFrom-Json
    if ($assets.schema -ne 3) { throw 'Expected inventory v3' }
    foreach ($group in 'devices','tailscale','windows','runners','services','connections') {
        $rows=@{}
        $dir=Join-Path (Split-Path $index) $group
        if (Test-Path -LiteralPath $dir) {
            foreach ($file in Get-ChildItem -LiteralPath $dir -Filter '*.json' -File) {
                $row=Get-Content -LiteralPath $file.FullName -Encoding UTF8 -Raw | ConvertFrom-Json
                if ($row.schema -ne 3 -or $row.id -cne $file.BaseName) { throw 'Invalid inventory record' }
                $rows.Add($row.id,$row.data)
            }
        }
        $assets | Add-Member -NotePropertyName $group -NotePropertyValue ([pscustomobject]$rows) -Force
    }
    $assets
}
