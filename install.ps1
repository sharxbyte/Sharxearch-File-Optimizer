<#
.SYNOPSIS
  Installs (or removes) Sharxearch File Optimizer: a private file index, local file search and the File Optimizer.

.DESCRIPTION
  One command, at most one Windows admin (UAC) prompt.
    Phase 0  asks every question up front (or takes the defaults with -Yes)
    Phase 1  ONE elevated step that makes every admin-level change at once, and only the ones still needed:
             Python + 7-Zip (winget), Developer Mode (lets the optimizer leave symlinks without admin),
             long paths, a reserved port, and the optional OneDrive policy / Defender exclusion
    Phase 2  per-user setup (no admin): app files, a hash-verified Python environment, the private index folder,
             a logon task (runs as you, hidden, never as SYSTEM), desktop and Start-menu shortcuts
  Re-running repairs or upgrades and keeps your index and settings. Every change is logged so -Uninstall can
  undo exactly what the installer did.

.EXAMPLE
  irm https://raw.githubusercontent.com/sharxbyte/Sharxearch-File-Optimizer/main/install.ps1 | iex
.EXAMPLE
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/sharxbyte/Sharxearch-File-Optimizer/main/install.ps1))) -Yes -IndexDir 'D:\Sharxearch-Files-Index'
.EXAMPLE
  .\install.ps1 -WhatIf          # show every change without making it
.EXAMPLE
  .\install.ps1 -Uninstall       # remove the app (keeps the index unless -DeleteIndex)
#>
[CmdletBinding()]
param(
    [string]$IndexDir,
    [switch]$Yes,
    [switch]$WhatIf,
    [switch]$Uninstall,
    [switch]$DeleteIndex,
    [switch]$BlockOneDriveFolders,
    [switch]$DefenderExclusion,
    [switch]$NoShortcuts,
    [string]$Phase = 'main',
    [string]$StateFile
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Repo = 'sharxbyte/Sharxearch-File-Optimizer'
$AppHome = Join-Path $env:LOCALAPPDATA 'Sharxearch-Files'
$Port = 38472
$TaskName = 'Sharxearch File Optimizer'
$LogPath = Join-Path $AppHome 'install-log.json'
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Say([string]$msg, [string]$color = 'Gray') { Write-Host $msg -ForegroundColor $color }
function Step([string]$msg) { Write-Host ''; Write-Host "== $msg" -ForegroundColor Cyan }
function Write-Json($obj, [string]$path) {
    $dir = Split-Path $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllText($path, ($obj | ConvertTo-Json -Depth 6), $Utf8)
}
function Read-Json([string]$path) {
    if (Test-Path -LiteralPath $path) { return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    return $null
}
function Ask([string]$question, [string]$default) {
    if ($Yes) { return $default }
    $a = Read-Host "$question [$default]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $default }
    return $a.Trim()
}
function Confirm-Choice([string]$question, [bool]$default) {
    if ($Yes) { return $default }
    $d = if ($default) { 'Y/n' } else { 'y/N' }
    $a = Read-Host "$question [$d]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $default }
    return $a.Trim().ToLower().StartsWith('y')
}
# Native programs (py, pip, winget, netsh) write progress and warnings to stderr. In Windows PowerShell 5.1 with
# $ErrorActionPreference = 'Stop' that would abort the script even with 2>$null, so run them with 'Continue'
# and judge success by $LASTEXITCODE instead.
function Invoke-Native([scriptblock]$Block) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Block 2>$null } finally { $ErrorActionPreference = $saved }
}

# ------------------------------------------------------------------ phase 1: elevated (runs in the UAC window)
if ($Phase -eq 'elevated') {
    $state = Read-Json $StateFile
    $done = @()
    $fail = @()
    function Invoke-Change([string]$name, [scriptblock]$action, $undo) {
        try { & $action; $script:done += [pscustomobject]@{ name = $name; undo = $undo } }
        catch { $script:fail += "$name : $($_.Exception.Message)" }
    }
    $wingetArgs = @('--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
    foreach ($t in $state.tasks) {
        switch ($t) {
            'python' { Invoke-Change 'Install Python 3.12' {
                    Invoke-Native { & winget install -e --id Python.Python.3.12 --scope machine @wingetArgs | Out-Null }
                    if ($LASTEXITCODE) { throw "winget exit code $LASTEXITCODE" } } $null }
            '7zip' { Invoke-Change 'Install 7-Zip' {
                    Invoke-Native { & winget install -e --id 7zip.7zip @wingetArgs | Out-Null }
                    if ($LASTEXITCODE) { throw "winget exit code $LASTEXITCODE" } } $null }
            'devmode' {
                $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
                $old = (Get-ItemProperty -Path $k -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
                Invoke-Change 'Developer Mode (symlinks without admin)' {
                    if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
                    Set-ItemProperty -Path $k -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord
                } @{ kind = 'reg'; path = $k; name = 'AllowDevelopmentWithoutDevLicense'; old = $old }
            }
            'longpaths' {
                $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
                $old = (Get-ItemProperty -Path $k -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
                Invoke-Change 'Long paths' { Set-ItemProperty -Path $k -Name LongPathsEnabled -Value 1 -Type DWord } @{ kind = 'reg'; path = $k; name = 'LongPathsEnabled'; old = $old }
            }
            'port' {
                Invoke-Change "Reserve port $($state.port)" {
                    Invoke-Native { & netsh int ipv4 add excludedportrange protocol=tcp startport=$($state.port) numberofports=1 store=persistent | Out-Null }
                    if ($LASTEXITCODE) { throw 'the port is in use or already reserved' }
                } @{ kind = 'port'; port = $state.port }
            }
            'kfm' {
                $k = 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive'
                Invoke-Change 'Stop OneDrive taking over Desktop/Documents/Pictures' {
                    New-Item -Path $k -Force | Out-Null
                    Set-ItemProperty -Path $k -Name KFMBlockOptIn -Value 1 -Type DWord
                } @{ kind = 'reg'; path = $k; name = 'KFMBlockOptIn'; old = $null }
            }
            'defender' {
                Invoke-Change 'Defender: skip the index folder' { Add-MpPreference -ExclusionPath $state.indexDir } @{ kind = 'defender'; path = $state.indexDir }
            }
            'undo' {
                foreach ($u in $state.undo) {
                    try {
                        if ($u.kind -eq 'reg') {
                            if ($null -eq $u.old) { Remove-ItemProperty -Path $u.path -Name $u.name -ErrorAction SilentlyContinue }
                            else { Set-ItemProperty -Path $u.path -Name $u.name -Value $u.old -Type DWord }
                        } elseif ($u.kind -eq 'port') {
                            Invoke-Native { & netsh int ipv4 delete excludedportrange protocol=tcp startport=$($u.port) numberofports=1 store=persistent | Out-Null }
                        } elseif ($u.kind -eq 'defender') {
                            Remove-MpPreference -ExclusionPath $u.path
                        }
                        $done += [pscustomobject]@{ name = "Reverted $($u.kind) $($u.name)$($u.port)$($u.path)"; undo = $null }
                    } catch { $fail += "undo $($u.kind): $($_.Exception.Message)" }
                }
            }
        }
    }
    Write-Json @{ done = $done; failed = $fail } ($StateFile + '.result.json')
    exit 0
}

function Invoke-Elevated([hashtable]$state, [string]$self) {
    $sf = Join-Path $env:TEMP ('sharxearch-files-' + [guid]::NewGuid().ToString('N') + '.json')
    Write-Json $state $sf
    Say 'Approve the Windows admin prompt to continue (one prompt for all of the above).' Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $self), '-Phase', 'elevated', '-StateFile', ('"{0}"' -f $sf))
    try { Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList $argList }
    catch { Say 'The admin prompt was declined: skipping the admin-level steps.' Yellow; return $null }
    $res = Read-Json ($sf + '.result.json')
    Remove-Item -LiteralPath $sf, ($sf + '.result.json') -ErrorAction SilentlyContinue
    return $res
}

# ------------------------------------------------------------------ helpers
function Get-Source {
    if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'app\server.py'))) { return $PSScriptRoot }
    Step 'Downloading Sharxearch File Optimizer'
    $zip = Join-Path $env:TEMP 'sharxearch-files.zip'
    $dest = Join-Path $env:TEMP 'sharxearch-files-src'
    Invoke-WebRequest -Uri "https://github.com/$Repo/archive/refs/heads/main.zip" -OutFile $zip -UseBasicParsing
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
    Remove-Item -LiteralPath $zip -Force
    return (Get-ChildItem -LiteralPath $dest -Directory | Select-Object -First 1).FullName
}

function Find-Python {
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        foreach ($v in '3.13', '3.12', '3.11', '3.10') {
            $p = Invoke-Native { & py.exe "-$v" -c 'import sys; print(sys.executable)' }
            if ($LASTEXITCODE -eq 0 -and $p) { return $p.Trim() }
        }
    }
    foreach ($c in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)) {
        if ($c.Source -like '*\WindowsApps\*') { continue }        # the Store stub, not a real Python
        $v = Invoke-Native { & $c.Source -c 'import sys; print(sys.version_info[0] * 100 + sys.version_info[1])' }
        if ($LASTEXITCODE -eq 0 -and [int]$v -ge 310) { return $c.Source }
    }
    return $null
}

function Find-SevenZip {
    foreach ($p in @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe")) { if (Test-Path -LiteralPath $p) { return $p } }
    return $null
}

function Get-DefaultIndexDir {
    $sys = $env:SystemDrive.ToUpper()
    $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 8GB } | Sort-Object FreeSpace -Descending)
    $pick = $drives | Where-Object { $_.DeviceID.ToUpper() -ne $sys } | Select-Object -First 1
    if ($pick) { return (Join-Path ($pick.DeviceID + '\') 'Sharxearch-Files-Index') }
    return (Join-Path $AppHome 'index')
}

function Get-Browser {
    foreach ($p in @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                     "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe", "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
                     "$env:LOCALAPPDATA\Chromium\Application\chrome.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                     "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
}

function Get-AiSuggestion {
    $ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
    $vram = [int64]0
    $cls = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
    Get-ChildItem -Path $cls -ErrorAction SilentlyContinue | ForEach-Object {
        $q = (Get-ItemProperty -Path $_.PSPath -Name 'HardwareInformation.qwMemorySize' -ErrorAction SilentlyContinue).'HardwareInformation.qwMemorySize'
        if ($q -and [int64]$q -gt $vram) { $vram = [int64]$q }
    }
    $vgb = [math]::Round($vram / 1GB)
    if ($vgb -ge 12 -or ($vgb -lt 2 -and $ram -ge 32)) { $tip = 'room for a 7-9B instruct model (about 5-6 GB at 4-bit); a small 3-4B model also works' }
    elseif ($vgb -ge 6 -or $ram -ge 16) { $tip = 'a small 3-4B instruct model at 4-bit (about 2.5-4 GB), e.g. Qwen3 4B, Phi-4 mini or Gemma 3 4B' }
    else { $tip = 'a small 3-4B instruct model at 4-bit (about 2.5 GB), e.g. Qwen3 4B or Phi-4 mini, or leave AI off' }
    return "This PC: $ram GB RAM, $vgb GB graphics memory. Suggested model: $tip."
}

function Stop-App {
    Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Stop-ScheduledTask -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -like "*$AppHome*server.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

$ShortcutDirs = @([Environment]::GetFolderPath('Desktop'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'))
$Shortcuts = @(@{ name = 'Sharxearch File Optimizer'; url = "http://127.0.0.1:$Port/" }, @{ name = 'Sharxearch File Search'; url = "http://127.0.0.1:$Port/search" })

# ------------------------------------------------------------------ uninstall
if ($Uninstall) {
    Step 'Removing Sharxearch File Optimizer'
    $log = Read-Json $LogPath
    $quar = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { Join-Path ($_.DeviceID + '\') 'Sharxearch-Quarantine' } | Where-Object { Test-Path -LiteralPath $_ })
    if ($quar.Count) { Say ("Quarantine folders still hold files (empty them in the app first, or delete them yourself): " + ($quar -join ', ')) Yellow }
    if ($WhatIf) {
        Say '[WhatIf] stop the app, remove the logon task, shortcuts, app files and Python environment'
        if ($log -and $log.elevated) { Say ('[WhatIf] revert (one admin prompt): ' + ((@($log.elevated) | ForEach-Object { $_.name }) -join ', ')) }
        return
    }
    Stop-App
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($d in $ShortcutDirs) { foreach ($s in $Shortcuts) { Remove-Item -LiteralPath (Join-Path $d ($s.name + '.lnk')) -ErrorAction SilentlyContinue } }
    foreach ($p in 'app', 'venv', 'logs') { $x = Join-Path $AppHome $p; if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Recurse -Force } }
    $undo = @()
    if ($log -and $log.elevated) { $undo = @($log.elevated | Where-Object { $_.undo } | ForEach-Object { $_.undo }) }
    if ($undo.Count -and (Confirm-Choice 'Revert the admin-level settings the installer changed (Developer Mode, long paths, port, policies)?' $true)) {
        $selfPath = if ($PSCommandPath) { $PSCommandPath } else { Join-Path (Get-Source) 'install.ps1' }
        $r = Invoke-Elevated @{ tasks = @('undo'); undo = $undo } $selfPath
        if ($r) { $r.done | ForEach-Object { Say ('  ' + $_.name) } }
    }
    if ($DeleteIndex) {
        $loc = Read-Json (Join-Path $AppHome 'location.json')
        if ($loc -and $loc.index_dir -and (Test-Path -LiteralPath $loc.index_dir)) { Remove-Item -LiteralPath $loc.index_dir -Recurse -Force }
        Remove-Item -LiteralPath $AppHome -Recurse -Force -ErrorAction SilentlyContinue
        Say 'Index and settings deleted.'
    } else {
        Say "Kept your index and settings ($AppHome). Run with -DeleteIndex to remove them too."
    }
    Say 'Python and 7-Zip were left installed (other programs may use them).'
    Say 'Done.' Green
    return
}

# ------------------------------------------------------------------ phase 0: questions
Say ''
Say 'Sharxearch File Optimizer: private file search, duplicates, large files, backups, broken files, installers.' Cyan
Say 'Everything stays on this PC. Nothing is deleted without asking, and every change can be undone.'
$src = Get-Source
$self = Join-Path $src 'install.ps1'
$prev = Read-Json $LogPath
$loc = Read-Json (Join-Path $AppHome 'location.json')

Step 'Choices'
if (-not $IndexDir) {
    $def = if ($loc -and $loc.index_dir) { $loc.index_dir } else { Get-DefaultIndexDir }
    $IndexDir = Ask 'Folder for the index (a drive with free space; it is private to your account)' $def
}
$IndexDir = [IO.Path]::GetFullPath($IndexDir)
if (-not $BlockOneDriveFolders) { $BlockOneDriveFolders = Confirm-Choice 'Stop OneDrive from moving Desktop/Documents/Pictures into the cloud (policy)?' $false }
if (-not $DefenderExclusion) { $DefenderExclusion = Confirm-Choice 'Let Microsoft Defender skip the index folder (faster indexing)?' $false }

$py = Find-Python
$tasks = @()
if (-not $py) { $tasks += 'python' }
if (-not (Find-SevenZip)) { $tasks += '7zip' }
$dm = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
if ($dm -ne 1) { $tasks += 'devmode' }
$lp = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
if ($lp -ne 1) { $tasks += 'longpaths' }
$ports = (Invoke-Native { & netsh int ipv4 show excludedportrange protocol=tcp }) -join "`n"
if ($ports -notmatch "\b$Port\s+$Port\b") { $tasks += 'port' }
if ($BlockOneDriveFolders) {
    $kfm = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\OneDrive' -Name KFMBlockOptIn -ErrorAction SilentlyContinue).KFMBlockOptIn
    if ($kfm -ne 1) { $tasks += 'kfm' }
}
if ($DefenderExclusion) { $tasks += 'defender' }
if (($tasks -contains 'python' -or $tasks -contains '7zip') -and -not (Get-Command winget.exe -ErrorAction SilentlyContinue)) {
    throw 'winget (App Installer) is missing. Install it from the Microsoft Store, or install Python 3.10+ and 7-Zip yourself, then run this again.'
}

Step 'Plan'
Say "  Index folder:   $IndexDir"
Say "  App folder:     $AppHome"
Say "  Web page:       http://127.0.0.1:$Port/ (this PC only)"
if ($tasks.Count) { Say ('  Admin changes (one prompt): ' + ($tasks -join ', ')) } else { Say '  Admin changes:  none needed' }
if ($WhatIf) { Say '[WhatIf] nothing was changed.' Yellow; return }

# ------------------------------------------------------------------ phase 1: one elevated step
$elevated = @()
if ($prev -and $prev.elevated) { $elevated = @($prev.elevated) }
if ($tasks.Count) {
    Step 'Admin-level changes'
    $r = Invoke-Elevated @{ tasks = $tasks; port = $Port; indexDir = $IndexDir } $self
    if ($r) {
        foreach ($d in @($r.done)) { Say "  done: $($d.name)" Green; if ($d.undo) { $elevated += $d } }
        foreach ($f in @($r.failed)) { Say "  failed: $f" Yellow }
    }
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
}

# ------------------------------------------------------------------ phase 2: per-user setup
Step 'Installing the app'
$py = Find-Python
if (-not $py) { throw 'Python 3.10 or newer was not found. Install it (https://www.python.org/downloads/windows/) and run this again.' }
Stop-App
New-Item -ItemType Directory -Force -Path $AppHome | Out-Null
$appDir = Join-Path $AppHome 'app'
if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
Copy-Item -LiteralPath (Join-Path $src 'app') -Destination $appDir -Recurse
Copy-Item -LiteralPath (Join-Path $src 'requirements.txt') -Destination $AppHome -Force

$venv = Join-Path $AppHome 'venv'
$vpy = Join-Path $venv 'Scripts\python.exe'
$vpyw = Join-Path $venv 'Scripts\pythonw.exe'
if (-not (Test-Path -LiteralPath $vpy)) { Invoke-Native { & $py -m venv $venv }; if ($LASTEXITCODE) { throw 'Could not create the Python environment.' } }
Say '  installing Python packages (hash-checked)'
Invoke-Native { & $vpy -m pip install --quiet --disable-pip-version-check --require-hashes -r (Join-Path $AppHome 'requirements.txt') }
if ($LASTEXITCODE) { throw 'pip install failed.' }

Write-Json @{ index_dir = $IndexDir } (Join-Path $AppHome 'location.json')
$null = Invoke-Native { & $vpy (Join-Path $appDir 'file_index.py') init }
if ($LASTEXITCODE) { throw 'Could not prepare the index folder.' }
Say "  index folder ready: $IndexDir (readable only by you, SYSTEM and Administrators)"

Step 'Logon task'
$action = New-ScheduledTaskAction -Execute $vpyw -Argument ('"{0}"' -f (Join-Path $appDir 'server.py')) -WorkingDirectory $appDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force `
    -Description 'Sharxearch File Optimizer: local file search and optimizer on 127.0.0.1 (runs as you).' | Out-Null
Start-ScheduledTask -TaskName $TaskName
Say '  runs at logon (hidden, as you); started now'

$made = @()
if (-not $NoShortcuts) {
    Step 'Shortcuts'
    $browser = Get-Browser
    $wsh = New-Object -ComObject WScript.Shell
    $icon = Join-Path $appDir 'web\file-optimizer.ico'
    foreach ($d in $ShortcutDirs) {
        foreach ($s in $Shortcuts) {
            $path = Join-Path $d ($s.name + '.lnk')
            $lnk = $wsh.CreateShortcut($path)
            if ($browser) { $lnk.TargetPath = $browser; $lnk.Arguments = '--app=' + $s.url }
            else { $lnk.TargetPath = $s.url }
            $lnk.IconLocation = $icon + ',0'
            $lnk.Description = $s.name
            $lnk.Save()
            $made += $path
        }
    }
    Say ('  ' + (($Shortcuts | ForEach-Object { $_.name }) -join ', '))
}

Write-Json @{ version = 1; installed = (Get-Date).ToString('s'); app = $AppHome; index_dir = $IndexDir; task = $TaskName
              shortcuts = $made; elevated = $elevated } $LogPath

Step 'AI assistance (optional)'
Say ('  ' + (Get-AiSuggestion))
$lms = @("$env:USERPROFILE\.lmstudio\bin\lms.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($lms) {
    Say '  LM Studio found. Load a model and start its local server (Developer tab); the app finds it automatically.'
} else {
    Say '  To use it: install LM Studio (https://lmstudio.ai), download a model of the size above, load it and start the'
    Say '  local server. Every feature also works without AI; turn it on or off under Settings.'
}

Step 'Done'
Say '  The first index scan starts within a minute and runs in the background (progress on the Drives tab).' Green
Say "  Open: http://127.0.0.1:$Port/  (or the 'Sharxearch File Optimizer' shortcut)" Green
Say '  Remove later with: install.ps1 -Uninstall'
Start-Sleep -Seconds 2
if (-not $Yes) { Start-Process "http://127.0.0.1:$Port/" }
