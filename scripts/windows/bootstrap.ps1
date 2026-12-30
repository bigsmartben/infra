# Run as the signed-in owner. No credentials are passed to this script.
$ErrorActionPreference='Stop'
function Ensure-Tool($name,$package) {
    if (!(Get-Command $name -ErrorAction SilentlyContinue)) {
        winget.exe install --id $package --exact --source winget --silent --disable-interactivity
        if ($LASTEXITCODE) { throw "Install or authorize $package, then resume" }
        $env:Path=[Environment]::GetEnvironmentVariable('Path','Machine')+';'+[Environment]::GetEnvironmentVariable('Path','User')+';'+$env:Path
        if (!(Get-Command $name -ErrorAction SilentlyContinue)) { throw "Refresh PATH for $name" }
    }
}
Ensure-Tool git.exe Git.Git
Ensure-Tool gh.exe GitHub.cli
if (!(Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object Source -NotLike '*\WindowsApps\python.exe')) {
    winget.exe install --id Python.Python.3.13 --exact --source winget --scope user --silent --disable-interactivity
    if ($LASTEXITCODE) { throw 'Python installation needs attention' }
    $env:Path="$env:LOCALAPPDATA\Programs\Python\Python313;"+$env:Path
}
Ensure-Tool tailscale.exe Tailscale.Tailscale
$env:GH_PROMPT_DISABLED='1'
$account=gh.exe api --hostname github.com user --jq .id
if ($LASTEXITCODE) {
    Remove-Item Env:GH_PROMPT_DISABLED
    gh.exe auth login --hostname github.com --web --git-protocol https
    if ($LASTEXITCODE) { throw 'Finish GitHub login, then resume' }
    $account=gh.exe api --hostname github.com user --jq .id
}
if ($account -ne '@OWNER_ID@') { throw 'Select the authorized GitHub owner and resume' }
$ts=tailscale.exe status --json | ConvertFrom-Json
if ($ts.BackendState -in 'NeedsLogin','Stopped','NoState') {
    # The system Tailscale client presents the login page.
    tailscale.exe up --timeout=2m
    if ($LASTEXITCODE) { throw 'Finish Tailscale login or node approval, then resume' }
}
if ((tailscale.exe status --json | ConvertFrom-Json).BackendState -ne 'Running') { throw 'Waiting for Tailscale' }
Write-Output 'Ready for scripts/onboard.py'
