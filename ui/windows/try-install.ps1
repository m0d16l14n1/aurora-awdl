# SPDX-License-Identifier: GPL-2.0-only
# The part of try.ps1 -Install that installs; it uses what is defined there.
$place = Join-Path $env:LOCALAPPDATA 'Programs\AWDL'
$installed = Join-Path $place 'AWDL.exe'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'AWDL.lnk'
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AWDL'
$icons = 'HKCU:\Control Panel\NotifyIconSettings'
$env:QSG_INFO = $env:AURORA_AWDL_TIMES = $env:QT_MESSAGE_PATTERN = $env:QT_FORCE_STDERR_LOGGING = $null

function Ours { @(Get-Process AWDL -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $installed }) }
function Wait-For([scriptblock]$what, [double]$seconds) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $what)) { if ($time.Elapsed.TotalSeconds -gt $seconds) { return $false }; Start-Sleep -Milliseconds 200 }
    $true
}
function Check($text, $ok) { if ($ok) { Say "ok     $text" } else { Bad $text } }
function Setup($name, [string]$words) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $here 'install.ps1')`" $words" -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $out "$name.txt") -RedirectStandardError (Join-Path $out "$name.err")
    $null = $p.Handle
    if (-not $p.WaitForExit(100000)) { Bad "${name}: hangs"; $p.Kill(); return }
    Check ("{0}: code {1}, {2:N1} s" -f $name, $p.ExitCode, $time.Elapsed.TotalSeconds) ($p.ExitCode -eq 0)
    $said = Get-Content (Join-Path $out "$name.err") -Raw -ErrorAction SilentlyContinue
    if ($said) { Say "  $said" }
}
function Complete($name) {
    $wanted = @(Get-ChildItem $here -Recurse -File | Where-Object { $_.FullName -notlike "$out\*" -and $_.Name -notin 'install.cmd', 'try.ps1', 'try-install.ps1', 'try-service.ps1' })
    $there = @(Get-ChildItem $place -Recurse -File -ErrorAction SilentlyContinue)
    Check "${name}: $($there.Count) of $($wanted.Count) files" ($there.Count -eq $wanted.Count -and
        ($there | Measure-Object Length -Sum).Sum -eq ($wanted | Measure-Object Length -Sum).Sum)
    Check "${name}: no half of it is left" (-not (Test-Path "$place.new") -and -not (Test-Path "$place.old"))
    $shortcut = if (Test-Path $link) { (New-Object -ComObject WScript.Shell).CreateShortcut($link) }
    Check "${name}: Start menu" ($shortcut -and $shortcut.TargetPath -eq $installed)
    $e = Get-ItemProperty $entry -ErrorAction SilentlyContinue
    Check "${name}: Settings > Apps has $($e.DisplayName) $($e.DisplayVersion), $([int]($e.EstimatedSize / 1KB)) MB" ($e.DisplayVersion -and $e.UninstallString)
    Check "${name}: starts with Windows" ((Get-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue).AWDL -eq "`"$installed`" --background")
    Check "${name}: runs, once" ((Wait-For { @(Ours).Count -eq 1 } 5) -and @(Ours).Count -eq 1)
}
# The program's own icon by the clock, enlarged: only that square of the screen
function Icon-Picture($name, $p) {
    $box = [Desk]::Icon($p.Id)
    $w = $box.Right - $box.Left; $h = $box.Bottom - $box.Top
    if ($w -le 0 -or $w -gt 200 -or $h -gt 200) { Bad "${name}: Windows does not say where the icon is"; return }
    $small = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($small)
    $g.CopyFromScreen($box.Left, $box.Top, 0, 0, $small.Size)
    $small.Save((Join-Path $out "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $small.Dispose()
    Say "${name}: icon at $($box.Left),$($box.Top), ${w}x$h"
}

# 0. From an earlier time
if (Test-Path $installed) {
    $p = @(Ours) | Select-Object -First 1
    $login = (Get-Process explorer -ErrorAction SilentlyContinue | Sort-Object StartTime | Select-Object -First 1).StartTime
    Check 'it was installed and came up by itself' ([bool]$p)
    if ($p) {
        Say ("  {0:N0} s after the desktop" -f ($p.StartTime - $login).TotalSeconds)
        Numbers 'since the login' $p
        Icon-Picture 'icon-login' $p
        if ([Desk]::Window($p.Id).Right -ne 0) { Bad 'it opened a window by itself' }
    }
}

# 1. Install, and what is there then
Setup 'install' '-ShowIcon -NoService'
Complete 'install'
$version = (Get-Item $installed -ErrorAction SilentlyContinue).VersionInfo
Say "  AWDL.exe: $($version.FileDescription) $($version.ProductVersion), $($version.CompanyName)"
$picture = [System.Drawing.Icon]::ExtractAssociatedIcon($installed)
if ($picture) { $picture.ToBitmap().Save((Join-Path $out 'exe-icon.png'), [System.Drawing.Imaging.ImageFormat]::Png) } else { Bad 'AWDL.exe has no icon' }
Check 'the Start menu lists it' (Wait-For { Get-StartApps | Where-Object Name -EQ 'AWDL' } 15)

Say ("  the first start: {0:N1} s of processor time so far" -f (@(Ours) | Select-Object -First 1).TotalProcessorTime.TotalSeconds)

# 2. Without a service: it says so, and costs nothing while it waits for one
$p = @(Ours) | Select-Object -First 1
if ($p) {
    # New files: Defender looks at each of them when the program starts for the first time
    if (Wait-For { $at = [Desk]::Icon($p.Id); $at.Right -gt $at.Left } 60) { Say ("  the icon is there {0:N1} s after the start" -f ((Get-Date) - $p.StartTime).TotalSeconds) }
    Start-Sleep 1; Icon-Picture 'icon' $p
    $known = Get-ChildItem $icons -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('ExecutablePath') -eq $installed }
    Check 'the icon is beside the clock, not behind the arrow' ($known -and $known.GetValue('IsPromoted') -eq 1)
    [Desk]::ClickIcon($p.Id) | Out-Null; Wait-For { [Desk]::Window($p.Id).Right -ne 0 } 15 | Out-Null; Start-Sleep 1; Picture 'installed-popup' $p
    [Desk]::ClickIcon($p.Id) | Out-Null; Start-Sleep 1
    $p.Refresh(); $before = $p.TotalProcessorTime.TotalMilliseconds; Start-Sleep 20; $p.Refresh()
    $used = $p.TotalProcessorTime.TotalMilliseconds - $before
    Check ("waiting: {0:N0} ms of processor time in 20 s" -f $used) ($used -lt 100)
    Numbers 'waiting' $p
}

# 3. From the Start menu, while it runs: the window of the one that runs
Start-Process $link; if ($p) { Wait-For { [Desk]::Window($p.Id).Right -ne 0 } 20 | Out-Null }; Start-Sleep 2
Check 'the Start menu entry starts no second one' (@(Ours).Count -eq 1)
if ($p) { Picture 'installed-window' $p }

# 4. As Windows starts it after a login: exactly that line
Ours | Stop-Process -Force; Start-Sleep 1
$line = (Get-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue).AWDL
if ($line -match '^"([^"]+)" (.*)$') { Start-Process $Matches[1] $Matches[2] -WorkingDirectory $env:SystemRoot }
Start-Sleep 3
$p = @(Ours) | Select-Object -First 1
Check 'the line for the start with Windows works, without a window' ($p -and [Desk]::Window($p.Id).Right -eq 0)

# 5. An update while it runs. The user has switched the start with Windows off: it stays off
Remove-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue
Setup 'update' '-NoService'
Check 'update: the start with Windows stays off' (-not (Get-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue))
Check 'update: runs, once' (@(Ours).Count -eq 1)

# 6. Remove it as Settings > Apps does, while it runs
$words = (Get-ItemProperty $entry -ErrorAction SilentlyContinue).QuietUninstallString -replace '^powershell\.exe ', ''
if ($words) {
    $gone = Start-Process powershell.exe $words -PassThru; $null = $gone.Handle
    if ($gone.WaitForExit(30000)) { Check "remove: code $($gone.ExitCode)" ($gone.ExitCode -eq 0) } else { Bad 'remove: hangs' }
    Check 'remove: nothing is left' (-not (Ours) -and -not (Test-Path $place) -and -not (Test-Path $link) -and -not (Test-Path $entry) -and
        -not (Get-ItemProperty $run 'AWDL' -ErrorAction SilentlyContinue))
}

# 7. And again, to stay
Setup 'install-again' '-ShowIcon -NoService'
Complete 'install-again'
