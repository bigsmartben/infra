# Only for a source plan already resolved by the caller. Does not fetch or run product code.
$ErrorActionPreference='Stop'
if ($env:OPERATION -cne 'plan' -or $env:SOURCE -cne 'source' -or $env:LAUNCH -cne 'false' -or
    $env:VERSION -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Expected pinned source plan' }
foreach ($item in $env:PROJECT,$env:TARGET,$env:COMPONENT) {
    if ($item -cnotmatch '\A[a-z][a-z0-9-]{0,39}\z') { throw 'Invalid route' }
}
$routes=Get-Content "$PSScriptRoot\..\inventory.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($env:RUNNER_NAME -cnotmatch '\Ainfra-[a-z0-9-]{1,40}\z') { throw 'Unexpected runner' }
$record=Get-Content "$PSScriptRoot\..\inventory\runners\$($env:RUNNER_NAME).json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($record.schema -ne 3 -or $record.id -cne $env:RUNNER_NAME) { throw 'Invalid runner record' }
$project=$routes.projects.($env:PROJECT)
$device=$routes.devices.($env:TARGET)
$runner=$record.data
if (!$project.windows.($env:COMPONENT) -or $device.platform -cne 'windows' -or
    $device.runner -cne $env:RUNNER_NAME -or $device.machine -ne $env:COMPUTERNAME -or
    $runner.device -cne $env:TARGET -or !$runner.service) { throw 'Unregistered route, machine or component' }
$service=Get-Service -Name $runner.service
$user=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=[Security.Principal.NTAccount]::new('NT SERVICE',$service.Name).Translate([Security.Principal.SecurityIdentifier])
if ($user.User.Value -ne 'S-1-5-20' -or $user.Groups -notcontains $sid -or
    (Get-Process -Id $PID).SessionId -ne 0 -or $service.StartType -ne 'Automatic' -or
    $service.Status -ne 'Running') { throw 'Unexpected runner service' }
$result=[ordered]@{operation='plan';project=$env:PROJECT;component=$env:COMPONENT;runner=$device.runner
    machine=$device.machine;target=$env:TARGET;callerCommit=$env:VERSION;cmdb=$env:GITHUB_SHA
    run=$env:GITHUB_RUN_ID;scope='Windows route only. Caller verifies source. No build or install.'}
$json=$result | ConvertTo-Json -Compress
Write-Output $json
$json | Out-File $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
