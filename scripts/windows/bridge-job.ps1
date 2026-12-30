# Generic Session 0 bridge for lifecycle jobs. Zero business hardcoding.
param([Parameter(Mandatory)][ValidateSet('authorize','execute')][string]$Phase)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"
$bridge = "$root\bridge"
if (!(Test-Path -LiteralPath "$root\common.ps1") -or
    (Get-FileHash "$root\common.ps1").Hash -cne (Get-FileHash "$PSScriptRoot\common.ps1").Hash) {
    throw 'Helper common.ps1 differs from reviewed main'
}
$me = Read-Record "$root\self.json"
$target = [string]$env:TARGET
$executor = [string]$env:EXECUTOR
$component = [string]$env:COMPONENT
$operation = [string]$env:OPERATION
$source = [string]$env:SOURCE
$version = [string]$env:VERSION
$artifactId = [string]$env:ARTIFACT_ID
$launch = [string]$env:LAUNCH
$project = [string]$env:PROJECT
$sha = [string]$env:GITHUB_SHA
$runId = [string]$env:GITHUB_RUN_ID
$attempt = [string]$env:GITHUB_RUN_ATTEMPT

if ($env:GITHUB_JOB -cne 'execute' -or
    ($executor -and $executor -cne $me.id) -or
    $operation -cnotin 'build','deploy','start','stop','restart','status' -or
    $source -cnotin 'source','artifact','none' -or
    $launch -cnotin 'true','false' -or
    $version -cnotmatch '\A[a-f0-9]{40}\z' -or
    $sha -cnotmatch '\A[a-f0-9]{40}\z' -or
    $runId -cnotmatch '\A[1-9][0-9]*\z' -or
    $attempt -cnotmatch '\A[1-9][0-9]*\z') {
    throw 'Invalid lifecycle request'
}
$runner = "infra-$($me.id)"
$record = Read-Record "$PSScriptRoot\..\..\inventory\runners\$runner.json"
$svcName = if ($record.data.service) { $record.data.service } elseif (Test-Path -LiteralPath "$root\service.json") { (Read-Record "$root\service.json").name } else { "actions.runner.@SLUG@.$runner" }
$svc = Get-Service -Name $svcName
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = [Security.Principal.NTAccount]::new('NT SERVICE',$svc.Name).Translate([Security.Principal.SecurityIdentifier])
if ($user.User.Value -ne 'S-1-5-20' -or $user.Groups -notcontains $sid -or
    (Get-Process -Id $PID).SessionId -ne 0 -or
    $me.machine -ne $env:COMPUTERNAME -or $env:RUNNER_NAME -cne $runner -or
    $record.data.device -cne $me.id -or $record.data.service_verified -ne $true -or
    $svc.Status -ne 'Running' -or $svc.StartType -ne 'Automatic') {
    throw 'Wrong service, runner or host'
}
if (!(Test-Path -LiteralPath "$bridge\bridge-owner.py") -or
    (Get-FileHash "$bridge\bridge-owner.py").Hash -cne (Get-FileHash "$PSScriptRoot\bridge-owner.py").Hash) {
    throw 'Bridge worker differs from reviewed main'
}

$name = "infra-$runId-$attempt"
if ($Phase -eq 'authorize') {
    $headers = @{
        Authorization = ('Bearer ' + $env:GH_TOKEN)
        Accept = 'application/vnd.github+json'
        'User-Agent' = 'infra-lifecycle-bridge'
    }
    $api = 'https://api.github.com/repos/@REPOSITORY@'
    $mainSha = (Invoke-RestMethod "$api/commits/main" -Headers $headers).sha
    if ($mainSha -cne $sha) { throw 'Stale CMDB main commit' }
    $projMeta = Invoke-RestMethod "$api/contents/inventory.json?ref=$sha" -Headers $headers
    $routes = $utf8.GetString([Convert]::FromBase64String($projMeta.content)) | ConvertFrom-Json
    $projRec = $routes.projects.$project
    if (!$projRec -or $projRec.schema -ne 1 -or $projRec.status -cne 'active') { throw 'Project not active' }
    $matches = @($projRec.grants | Where-Object {
        $_.operation -ceq $operation -and $_.component -ceq $component -and
        $_.target -ceq $target -and $_.revision -ceq $version
    })
    if ($matches.Count -ne 1) { throw 'Missing or ambiguous grant' }
    $grant = $matches[0]
    if ($grant.adapter.job -cne 'execute' -or $grant.adapter.step -cne 'Execute lifecycle operation') {
        throw 'Unexpected adapter job or step'
    }
    foreach ($pair in @(@{k='workflow';p='.github/workflows/deploy.yml'}, @{k='executor';p='scripts/execute.py'})) {
        $blob = (git -C "$PSScriptRoot\..\.." hash-object $pair.p).Trim()
        if ($LASTEXITCODE -ne 0 -or $blob -cne $grant.adapter.($pair.k)) { throw 'Adapter blob mismatch' }
    }
    if ($target -cne $me.id) {
        $devMeta = Invoke-RestMethod "$api/contents/inventory/devices/$target.json?ref=$sha" -Headers $headers
        $devRec = $utf8.GetString([Convert]::FromBase64String($devMeta.content)) | ConvertFrom-Json
        if ($devRec.schema -ne 3 -or $devRec.data.via -cne $me.id -or $devRec.data.platform.ToLowerInvariant() -cne 'android') {
            throw 'Target is not attached to this USB host'
        }
    }
    if ($operation -eq 'build' -and ($source -cne 'source' -or $artifactId -or $launch -cne 'false')) {
        throw 'Invalid build inputs'
    }
    if ($operation -eq 'deploy') {
        if ($source -cne 'artifact' -or $artifactId -cnotmatch '\A[1-9][0-9]*\z') {
            throw 'Deploy requires numeric artifact_id'
        }
        $artInfo = Invoke-RestMethod "$api/actions/artifacts/$artifactId" -Headers $headers
        if ($artInfo.expired -or [string]$artInfo.id -cne $artifactId -or !$artInfo.digest) {
            throw 'Artifact missing or expired'
        }
        $srcRun = Invoke-RestMethod "$api/actions/runs/$($artInfo.workflow_run.id)" -Headers $headers
        if ($srcRun.path -cne '.github/workflows/deploy.yml' -or $srcRun.head_branch -cne 'main' -or
            $srcRun.event -cne 'workflow_dispatch' -or $srcRun.conclusion -cne 'success' -or
            [string]$srcRun.actor.id -cne '@OWNER_ID@' -or
            [string]$srcRun.triggering_actor.id -cne '@OWNER_ID@' -or
            [string]$srcRun.repository.id -cne '@REPO_ID@') {
            throw 'Artifact source run is untrusted'
        }
        if ($artInfo.name -notlike "$project-$component-*") {
            throw 'Artifact does not match project/component'
        }
        $zipPath = "$bridge\in\$name.zip"
        $stageDir = "$bridge\in\$name"
        if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
        Invoke-WebRequest -UseBasicParsing -Uri "https://api.github.com/repos/@REPOSITORY@/actions/artifacts/$artifactId/zip" -Headers $headers -OutFile $zipPath
        $actualDigest = 'sha256:' + (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualDigest -cne $artInfo.digest) {
            Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
            throw 'Artifact digest mismatch'
        }
        Expand-Archive -LiteralPath $zipPath -DestinationPath $stageDir -Force
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        if (!(Test-Path -LiteralPath "$stageDir\bundle.zip")) {
            throw 'Missing bundle.zip inside artifact'
        }
    } elseif ($operation -cne 'build' -and ($source -cne 'none' -or $artifactId -or $launch -cne 'false')) {
        throw 'Invalid control/status inputs'
    }
    Write-Output "Authorized $operation $project/$component -> $target on $runner ($sha)"
    exit 0
}

$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$task = $scheduler.GetFolder('\').GetTask('DevInfra-@REPO_ID@-Bridge')
if ($task.State -ne 3) { throw 'Bridge task busy or unavailable' }
$nonce = [guid]::NewGuid().ToString('N')
$payload = [ordered]@{
    nonce = $nonce
    run = $runId
    attempt = $attempt
    sha = $sha
    project = $project
    component = $component
    target = $target
    version = $version
    operation = $operation
    source = $source
    artifact_id = $artifactId
    launch = $launch
}
Save-Record "$bridge\request.json" $payload
$null = $task.Run($null)
$start = [datetime]::UtcNow
$result = $null
while ([datetime]::UtcNow -lt $start.AddMinutes(55)) {
    Start-Sleep -Seconds 2
    try {
        $r = Read-Record "$bridge\result.json"
        if ($r.nonce -ceq $nonce) { $result = $r; break }
    } catch {}
    if ($task.State -eq 3 -and [datetime]::UtcNow -gt $start.AddSeconds(30)) { break }
}
if (!$result) { throw 'No matching owner bridge receipt' }
if ($result.ok -ne $true) { throw "Bridge task failed: $($result.error)" }
$outDir = "$bridge\out\$name"
$receiptPath = "$outDir\receipt.json"
if (!(Test-Path -LiteralPath $receiptPath)) { throw 'Missing receipt.json' }
$receiptHash = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($receiptHash -cne $result.receipt_sha256) { throw 'Receipt SHA-256 mismatch' }
"receipt=$receiptPath" | Out-File $env:GITHUB_OUTPUT -Encoding utf8 -Append
"artifact=$($result.artifact)" | Out-File $env:GITHUB_OUTPUT -Encoding utf8 -Append
if ($operation -eq 'build') {
    $bundlePath = "$outDir\bundle.zip"
    if (!(Test-Path -LiteralPath $bundlePath)) { throw 'Missing bundle.zip' }
    $bundleHash = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($bundleHash -cne $result.bundle_sha256) { throw 'Bundle SHA-256 mismatch' }
    "bundle=$bundlePath" | Out-File $env:GITHUB_OUTPUT -Encoding utf8 -Append
}
$summary = "Session=0 runner=$runner host=$env:COMPUTERNAME op=$operation project=$project/$component target=$target commit=$version"
Write-Output $summary
$summary | Out-File $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
