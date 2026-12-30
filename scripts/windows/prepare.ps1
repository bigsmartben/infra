#Requires -RunAsAdministrator
# Windows PowerShell 5.1. Only clean installs or an exact, already managed device.
param([Parameter(Mandatory)][string]$Device,[Parameter(Mandatory)][string]$Node,
      [Parameter(Mandatory)][string]$OwnerSid,[switch]$RetireForeground)
. "$PSScriptRoot\common.ps1"
Assert-DeviceId $Device
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $OwnerSid) { throw 'Wrong elevation identity' }
$assets=Read-Inventory "$PSScriptRoot\..\..\inventory\assets.json"
$ts=& "$env:ProgramFiles\Tailscale\tailscale.exe" status --json | ConvertFrom-Json
$self=$ts.Self
$ip=@($self.TailscaleIPs | Where-Object { $_ -like '100.*' })
if ($ts.BackendState -ne 'Running' -or !$self.Online -or $self.Expired -or $self.ID -cne $Node -or
    $ip.Count -ne 1 -or $self.HostName -ne $env:COMPUTERNAME -or
    $ts.CurrentTailnet.MagicDNSSuffix -ne $assets.windows_policy.dns_suffix -or
    [string]$self.UserID -ne [string]$assets.windows_policy.owner_id) { throw 'Check Tailscale identity' }
$ip=$ip[0]
$known=$assets.windows.$Device
$folder=if ($known) { $known.key_folder } else { 'dev-infra-device' }
if ($known) { Assert-Network (Get-ProfileRecord $assets $Device) $null }
$label='infra-'+$Device
$service='actions.runner.@SLUG@.'+$label
$repo='repos/@REPOSITORY@'
$env:GH_PROMPT_DISABLED='1'
$env:GH_HOST='github.com'
if ((gh.exe api user --jq .id) -ne '@OWNER_ID@') { throw 'GitHub owner login required' }
$info=gh.exe api $repo | ConvertFrom-Json
if ([string]$info.id -ne '@REPO_ID@' -or !$info.private -or !$info.permissions.admin -or $info.default_branch -ne 'main') { throw 'Private repository admin required' }
$existing=Get-CimInstance Win32_Service | Where-Object Name -like 'actions.runner.@SLUG@.*'
if ($existing -and (@($existing).Count -ne 1 -or $existing.Name -ne $service)) { throw 'Check other infra runner' }
$runnerPattern='(?i)(^|[\\"\s''])(run\.cmd|Runner\.Listener\.exe)($|[\\"\s''])'
$fgProcs=@(Get-CimInstance Win32_Process -Filter "Name='Runner.Listener.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 })
if ($RetireForeground) {
    if (@(Get-CimInstance Win32_Process -Filter "Name='Runner.Worker.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 }).Count) {
        throw 'Foreground runner is executing a job; wait for completion before retiring'
    }
    $fgDirs=@()
    function Add-RunnerDirs([string]$text, [string]$baseDir) {
        if ($baseDir -and (Test-Path -LiteralPath "$baseDir\.runner")) { $script:fgDirs += $baseDir }
        if ($text) {
            foreach ($m in [regex]::Matches($text, '(?i)([A-Za-z]:\\[^"''\r\n<>|*?\t]+?\\(?:run\.cmd|bin\\Runner\.Listener\.exe))')) {
                $hitPath = $m.Groups[1].Value
                $dir = if ($hitPath -match '(?i)\\bin\\Runner\.Listener\.exe$') { Split-Path (Split-Path $hitPath) } else { Split-Path $hitPath }
                if ($dir) { $script:fgDirs += $dir }
            }
        }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $_.State -ne 'Disabled' -and (
            $_.TaskName -like 'DevInfra-infra-*' -or
            @($_.Actions | Where-Object { "$($_.Execute) $($_.Arguments)" -match $runnerPattern }).Count -gt 0
        )
    })) {
        foreach ($act in @($t.Actions)) {
            Add-RunnerDirs "$($act.Execute) $($act.Arguments)" $act.WorkingDirectory
        }
        Disable-ScheduledTask -InputObject $t | Out-Null
    }
    foreach ($regPath in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
        if (Test-Path -LiteralPath $regPath) {
            $key=Get-Item -LiteralPath $regPath -ErrorAction SilentlyContinue
            if ($key) {
                foreach ($valName in @($key.GetValueNames())) {
                    $valText=[string]$key.GetValue($valName,'')
                    if ($valText -match $runnerPattern) {
                        Add-RunnerDirs $valText $null
                        Remove-ItemProperty -LiteralPath $regPath -Name $valName
                    }
                }
            }
        }
    }
    $archiveDir='C:\ProgramData\DevInfra-@REPO_ID@-retired-startup'
    foreach ($sDir in @(@([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })) {
        $wsh=$null
        foreach ($item in @(Get-ChildItem -LiteralPath $sDir -File -ErrorAction SilentlyContinue)) {
            $hit=$false
            if ($item.Extension -ieq '.lnk') {
                try {
                    if (!$wsh) { $wsh=New-Object -ComObject WScript.Shell }
                    $sc=$wsh.CreateShortcut($item.FullName)
                    $combined="$($sc.TargetPath) $($sc.Arguments)"
                    if ($combined -match $runnerPattern) {
                        Add-RunnerDirs $combined $sc.WorkingDirectory
                        $hit=$true
                    }
                } catch {}
            } elseif ($item.Extension -in '.cmd','.bat','.ps1','.vbs' -and $item.Length -le 65536) {
                $body=[IO.File]::ReadAllText($item.FullName)
                if ($item.Name -ieq 'run.cmd' -or ($body -match $runnerPattern)) {
                    Add-RunnerDirs $body $item.DirectoryName
                    $hit=$true
                }
            }
            if ($hit) {
                if (!(Test-Path -LiteralPath $archiveDir)) { $null=New-Item -ItemType Directory -Path $archiveDir }
                Move-Item -LiteralPath $item.FullName -Destination (Join-Path $archiveDir ((Get-Date -Format 'yyyyMMddHHmmss')+'-'+$item.Name))
            }
        }
    }
    foreach ($proc in $fgProcs) {
        if ($proc.ExecutablePath) { $fgDirs += (Split-Path (Split-Path $proc.ExecutablePath)) }
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
    if ($fgProcs.Count) {
        $waitUntil=(Get-Date).AddSeconds(10)
        while (@(Get-CimInstance Win32_Process -Filter "Name='Runner.Listener.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 }).Count -and (Get-Date) -lt $waitUntil) {
            Start-Sleep -Milliseconds 500
        }
    }
    foreach ($fgDir in @($fgDirs | Select-Object -Unique)) {
        if ((Test-Path -LiteralPath "$fgDir\.runner") -and !(Test-Path -LiteralPath "$fgDir\.service") -and (Test-Path -LiteralPath "$fgDir\config.cmd")) {
            $cfg=Get-Content -LiteralPath "$fgDir\.runner" -Encoding UTF8 -Raw | ConvertFrom-Json
            if (([string]$cfg.gitHubUrl).TrimEnd('/') -ieq 'https://github.com/@REPOSITORY@') {
                Push-Location $fgDir
                try {
                    $env:ACTIONS_RUNNER_INPUT_TOKEN=gh.exe api -X POST "$repo/actions/runners/remove-token" --jq .token
                    if (!$LASTEXITCODE -and $env:ACTIONS_RUNNER_INPUT_TOKEN) {
                        & .\config.cmd remove --unattended | Out-Null
                    }
                } finally {
                    Remove-Item Env:ACTIONS_RUNNER_INPUT_TOKEN -ErrorAction SilentlyContinue
                    Pop-Location
                }
            }
        }
    }
    $fgProcs=@(Get-CimInstance Win32_Process -Filter "Name='Runner.Listener.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 })
}
if ($fgProcs.Count) { throw 'Foreground console runner active; confirm --retire-foreground first' }
if (!$known -and !$existing -and @(Get-ScheduledTask -TaskName "DevInfra-$label" -ErrorAction SilentlyContinue | Where-Object State -ne 'Disabled').Count) { throw 'Review legacy login task' }
$ssh='C:\ProgramData\ssh'
$cfg="$ssh\sshd_config"
$keys="$ssh\dev_infra_authorized_keys"
$marker='# Managed by dev-infra for '+$Node
$server=Get-Service sshd -ErrorAction SilentlyContinue
if (!$known -and ($server -or (Test-Path -LiteralPath $cfg)) -and
    (!(Test-Path -LiteralPath $cfg) -or (Get-Content -LiteralPath $cfg -First 1) -cne $marker)) {
    throw 'Review existing SSH server before adoption. No overwrite.'
}
if ($known) {
    # Adding a second service must never alter SSH, firewall or the owner's agent.
    $pub=Join-Path $HOME ".ssh\$folder\id_ed25519.pub"
    if ((Get-PublicKey $pub) -cne $known.client_key) { throw 'Unexpected public identity' }
    & "$sshBin\ssh-add.exe" -T $pub
    if ($LASTEXITCODE) { throw 'Owner agent signing failed' }
} else {
    if (!(Test-Path "$sshBin\ssh-add.exe")) {
        $cap=Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0'
        if ($cap.RestartNeeded) { throw 'Pending OS restart. Do not restart automatically.' }
    }
    Set-Service ssh-agent -StartupType Automatic
    Start-Service ssh-agent
    $dir=Join-Path $HOME ".ssh\$folder"
    $key=Join-Path $dir id_ed25519
    if (!(Test-Path -LiteralPath $dir)) {
        if ($known) { throw 'Restore existing identity' }
        $null=New-Item -Path $dir -ItemType Directory
        & "$sshBin\ssh-keygen.exe" -q -t ed25519 -N '""' -f $key -C $label
        if ($LASTEXITCODE) { throw 'Key creation failed' }
    }
    if (!(Test-Path -LiteralPath $key)) { throw 'Incomplete identity' }
    $client=Get-PublicKey "$key.pub"
    if ($known -and $known.client_key -cne $client) { throw 'Identity changed' }
    $derived=& "$sshBin\ssh-keygen.exe" -y -P '""' -f $key
    if ($LASTEXITCODE -or !(($derived+' ').StartsWith($client+' '))) { throw 'Private key does not match' }
    $listed=& "$sshBin\ssh-add.exe" -l -E sha256
    if (!(($listed -join ' ').Contains((Get-KeyFingerprint $client)))) {
        & "$sshBin\ssh-add.exe" $key
        if ($LASTEXITCODE) { throw 'Load this identity into the owner agent' }
    }
    & "$sshBin\ssh-add.exe" -T "$key.pub"
    if ($LASTEXITCODE) { throw 'Owner agent signing failed' }
    if (!$known) {
        if (!$server) {
            $cap=Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
            if ($cap.RestartNeeded) { throw 'Pending OS restart. Do not restart automatically.' }
            if (Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue) {
                Disable-NetFirewallRule -Name OpenSSH-Server-In-TCP | Out-Null
            }
        }
        if (!(Test-Path -LiteralPath $cfg)) {
            if (!(Test-Path $ssh)) { $null=New-Item -Path $ssh -ItemType Directory }
            if (Test-Path $keys) { throw 'Unexpected existing authorized keys' }
            & "$sshBin\ssh-keygen.exe" -A
            if ($LASTEXITCODE) { throw 'SSH host key creation failed' }
            $null=New-Item -ItemType File -Path $keys
            $lines=@($marker,'Port 22',"ListenAddress $ip",'HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key',
                ('AllowUsers '+$env:USERNAME.ToLowerInvariant()),'AuthorizedKeysFile __PROGRAMDATA__/ssh/dev_infra_authorized_keys',
                'PubkeyAuthentication yes','PasswordAuthentication no','AuthenticationMethods publickey','DisableForwarding yes',
                'Subsystem sftp sftp-server.exe')
            [IO.File]::WriteAllLines($cfg,$lines,$utf8)
            foreach ($path in $keys,$cfg) {
                icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
                if ($LASTEXITCODE) { throw 'Check OpenSSH file permissions' }
            }
        }
        if ((Get-Content $cfg -First 1) -cne $marker) { throw 'Review SSH configuration' }
        & "$sshBin\sshd.exe" -t
        if ($LASTEXITCODE) { throw 'SSH server configuration failed' }
        sc.exe config sshd start= delayed-auto depend= Tailscale
        if ($LASTEXITCODE) { throw 'Check sshd startup' }
        Start-Service sshd
    }
}
$hostKey=Get-PublicKey "$ssh\ssh_host_ed25519_key.pub"
if ($known -and $known.host_key -cne $hostKey) { throw 'Host identity changed' }
if ((Get-Service sshd).Status -ne 'Running') { throw 'Review existing sshd status' }
if (!$existing) {
    $list=gh.exe api "$repo/actions/runners?per_page=100" | ConvertFrom-Json
    if ($LASTEXITCODE -or !$list -or $list.total_count -gt 100 -or $label -in $list.runners.name) { throw 'Cannot claim runner name' }
    $packages=gh.exe api "$repo/actions/runners/downloads" | ConvertFrom-Json
    $pkg=@($packages | Where-Object { $_.os -eq 'win' -and $_.architecture -eq 'x64' })
    if (!$pkg.Count) {
        $release=gh.exe api repos/actions/runner/releases/latest | ConvertFrom-Json
        $pkg=@($release.assets | Where-Object { $_.name -match '^actions-runner-win-x64-[0-9.]+\.zip$' -and $_.digest -match '^sha256:[a-f0-9]{64}$' } |
            ForEach-Object { [pscustomobject]@{download_url=$_.browser_download_url;sha256_checksum=$_.digest.Substring(7)} })
    }
    if ($pkg.Count -ne 1) { throw 'Windows x64 package unavailable' }
    $pkg=$pkg[0]
    if ($pkg.sha256_checksum -notmatch '^[a-f0-9]{64}$' -or
        $pkg.download_url -notmatch '^https://github\.com/actions/runner/releases/download/v(\d+\.\d+\.\d+)/actions-runner-win-x64-\1\.zip$') { throw 'Unexpected runner package' }
    $base="C:\ProgramData\DevInfra-@REPO_ID@-Runner-$Device"
    if (Test-Path -LiteralPath $base) { throw 'Review unfinished runner setup, do not replace' }
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    $null=[IO.Directory]::CreateDirectory($base,$acl)
    $zip="$base\runner.zip"
    $ProgressPreference='SilentlyContinue'
    $cached=Join-Path $PSScriptRoot 'runner.zip'
    if ((Test-Path -LiteralPath $cached) -and (Get-FileHash $cached).Hash -eq $pkg.sha256_checksum) {
        Copy-Item -LiteralPath $cached -Destination $zip
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri $pkg.download_url -OutFile $zip
    }
    if ((Get-FileHash $zip).Hash -ne $pkg.sha256_checksum) { throw 'Runner package checksum failed' }
    Expand-Archive -LiteralPath $zip -DestinationPath $base
    Remove-Item -LiteralPath $zip
    Push-Location $base
    try {
        $env:ACTIONS_RUNNER_INPUT_TOKEN=gh.exe api -X POST "$repo/actions/runners/registration-token" --jq .token
        if ($LASTEXITCODE -or !$env:ACTIONS_RUNNER_INPUT_TOKEN) { throw 'Runner registration permission required' }
        & .\config.cmd --unattended --url https://github.com/@REPOSITORY@ --name $label --labels $label --noDefaultLabels --work _work --runasservice | Out-Null
        if ($LASTEXITCODE) { throw 'Review runner installation without replacing registration' }
    } finally {
        Remove-Item Env:ACTIONS_RUNNER_INPUT_TOKEN -ErrorAction SilentlyContinue
        Pop-Location
    }
    sc.exe config $service start= delayed-auto
    if ($LASTEXITCODE) { throw 'Runner startup failed' }
    sc.exe sidtype $service unrestricted
    if ($LASTEXITCODE) { throw 'Service SID failed' }
    if (Get-Process Runner.Worker -ErrorAction SilentlyContinue | Where-Object Path -like "$base\*") { throw 'Runner busy' }
    Restart-Service $service
    $limit=(Get-Date).AddSeconds(45)
    do {
        Start-Sleep -Seconds 2
        $process=(Get-CimInstance Win32_Service | Where-Object Name -eq $service).ProcessId
        $listener=Get-CimInstance Win32_Process -Filter "ParentProcessId=$process" | Where-Object Name -eq 'Runner.Listener.exe'
    } until ($listener -or (Get-Date) -gt $limit)
}
$svc=Get-CimInstance Win32_Service | Where-Object Name -eq $service
if ($svc.State -ne 'Running' -or $svc.StartMode -ne 'Auto' -or $svc.StartName -notin 'NT AUTHORITY\NetworkService','NT AUTHORITY\Network Service') { throw 'Check Windows runner service' }
