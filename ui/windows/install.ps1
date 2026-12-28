# SPDX-License-Identifier: GPL-2.0-only
# Installs AWDL for the user who runs it, or updates it. Windows asks for an administrator once, for the service
# (service.ps1); without one, or with -NoService, only the program itself is installed:
#   powershell -ExecutionPolicy Bypass -File install.ps1      (install.cmd does the same)
# It goes to %LOCALAPPDATA%\Programs\AWDL, into the Start menu, and starts with Windows. Settings > Apps removes
# it again, or -Remove. Neither touches files that were received.
param(
    [switch]$Remove,
    [switch]$NoAutostart, # do not start with Windows; the program's own settings can change that later
    [switch]$ShowIcon,    # beside the clock at once, not behind the arrow
    [switch]$NoService,   # leave the service as it is
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$from = Split-Path -Parent $MyInvocation.MyCommand.Path
$place = Join-Path $env:LOCALAPPDATA 'Programs\AWDL'
$exe = Join-Path $place 'AWDL.exe'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'AWDL.lnk'
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AWDL'
$icons = 'HKCU:\Control Panel\NotifyIconSettings'
Set-Location $env:SystemRoot # a folder somebody is in cannot be renamed or removed

function Say($text) { if (-not $Quiet) { Write-Host $text } }
function Running { @(Get-Process AWDL -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }) }
function Wait-For([scriptblock]$what, [double]$seconds) {
    $end = [DateTime]::Now.AddSeconds($seconds)
    while (-not (& $what)) { if ([DateTime]::Now -gt $end) { return $false }; Start-Sleep -Milliseconds 200 }
    $true
}
function Stop-Program {
    if (-not (Running)) { return }
    Start-Process $exe '--quit' | Out-Null
    if (-not (Wait-For { -not (Running) } 5)) { Running | Stop-Process -Force; Wait-For { -not (Running) } 5 | Out-Null }
}
# A virus scanner may still have a file open for a moment
function Again([scriptblock]$what) {
    for ($i = 1; ; $i++) { try { & $what; return } catch { if ($i -ge 10) { throw }; Start-Sleep -Milliseconds 500 } }
}
function Clear-Folder($folder) { if (Test-Path -LiteralPath $folder) { Again { Remove-Item -LiteralPath $folder -Recurse -Force } } }

# The service is for all users of this computer, and a new one is only needed when its program is another one
function Set-Service-Program([string]$words) {
    $script = Join-Path $(if ($words) { $place } else { $from }) 'service.ps1'
    $programs = Join-Path $env:ProgramFiles 'AWDL' # aurora-awdld.exe, the service, and aurora-awdl.exe, the command
    if ($NoService -or -not (Test-Path -LiteralPath $script)) { return }
    if ($words) { if (-not (Test-Path -LiteralPath $programs)) { return } }
    else {
        if (-not (Test-Path -LiteralPath (Join-Path $from 'aurora-awdld.exe'))) { return }
        $other = 'aurora-awdld.exe', 'aurora-awdl.exe' | Where-Object {
            $there = Join-Path $programs $_
            -not (Test-Path -LiteralPath $there) -or (Get-FileHash -LiteralPath (Join-Path $from $_)).Hash -ne (Get-FileHash -LiteralPath $there).Hash
        }
        if (-not $other -and (Get-Service AuroraAwdl -ErrorAction SilentlyContinue)) { return }
    }
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $how = if ($admin) { @{} } else { @{ Verb = 'RunAs' } }
    try {
        $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$script`" $words" -PassThru -Wait -WindowStyle Hidden @how
        if ($p.ExitCode -ne 0) { Say "The service could not be changed (code $($p.ExitCode))." }
    } catch { Say "The service was not changed: $($_.Exception.Message)" }
}

if ($Remove) {
    Set-Service-Program '-Remove'
    Stop-Program
    Remove-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue
    Remove-ItemProperty $approved 'AWDL' -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $exe) { Clear-Folder $place }
    Remove-Item $entry -Recurse -Force -ErrorAction SilentlyContinue
    Say 'AWDL is removed.'
    exit 0
}

if (-not (Test-Path -LiteralPath (Join-Path $from 'AWDL.exe'))) { throw "There is no AWDL.exe in $from" }
$update = Test-Path $entry
if ($from -ne $place) {
    # The new version is complete before the old one goes, and the old one comes back if that fails
    $new = "$place.new"; $old = "$place.old"
    Clear-Folder $new
    New-Item -ItemType Directory -Force $new | Out-Null
    Get-ChildItem -LiteralPath $from | Where-Object { $_.Name -notin 'out', 'try.ps1', 'try-install.ps1', 'try-service.ps1', 'install.cmd' } | Copy-Item -Destination $new -Recurse
    Stop-Program
    Clear-Folder $old
    if (Test-Path -LiteralPath $place) { Again { Rename-Item -LiteralPath $place $old } }
    try { Again { Rename-Item -LiteralPath $new $place } } catch {
        if (Test-Path -LiteralPath $old) { Rename-Item -LiteralPath $old $place }
        throw
    }
    try { Clear-Folder $old } catch { Say "$old could not be removed: $_" }
}

Set-Service-Program ''

$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
$shortcut.TargetPath = $exe
$shortcut.WorkingDirectory = $env:USERPROFILE
$shortcut.IconLocation = "$exe,0"
$shortcut.Description = 'Share files with iPhones, iPads and Macs nearby'
$shortcut.Save()

# An update leaves it as the user has it
$starts = if ($update) { [bool](Get-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue) } else { -not $NoAutostart }
if ($starts) { New-Item $run -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty $run 'AWDL' "`"$exe`" --background" }

$ask = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $place 'install.ps1')`" -Remove -Quiet"
New-Item $entry -Force | Out-Null
$size = (Get-ChildItem -LiteralPath $place -Recurse -File | Measure-Object Length -Sum).Sum
foreach ($value in @{
        DisplayName = 'AWDL'; DisplayVersion = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion; Publisher = 'Aurora Silicon'
        DisplayIcon = "$exe,0"; InstallLocation = $place; UninstallString = $ask; QuietUninstallString = $ask
        InstallDate = (Get-Date -Format 'yyyyMMdd'); NoModify = 1; NoRepair = 1; EstimatedSize = [int]($size / 1KB)
    }.GetEnumerator()) { Set-ItemProperty $entry $value.Key $value.Value }

Start-Process $exe '--background' -WorkingDirectory $env:USERPROFILE
if ($ShowIcon) {
    # Windows writes down each icon it has seen, and there whether it is shown. The first start of new files takes
    # up to half a minute: Defender looks at them
    $seen = { @(Get-ChildItem $icons -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('ExecutablePath') -eq $exe }) }
    if (Wait-For { & $seen } 45) { & $seen | ForEach-Object { Set-ItemProperty $_.PSPath 'IsPromoted' 1 -Type DWord } } else { Say 'Windows has not noticed the icon yet.' }
}
Say $(if ($update) { 'AWDL is up to date and running.' } else { 'AWDL is installed and running: its icon is by the clock, maybe behind the arrow. Drag it out once.' })
