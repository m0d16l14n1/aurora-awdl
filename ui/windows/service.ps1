# SPDX-License-Identifier: GPL-2.0-only
# Installs or updates the service that receives and sends for AWDL.exe, and the command aurora-awdl, or removes
# them with -Remove. install.ps1 runs this as an administrator. They go to Program Files: as the system, nothing may
# run that a user can change.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$name = 'AuroraAwdl'
$from = Split-Path -Parent $MyInvocation.MyCommand.Path
$place = Join-Path $env:ProgramFiles 'AWDL'
$exe = Join-Path $place 'aurora-awdld.exe'
$kept = Join-Path $env:ProgramData 'Aurora AWDL'

function Stop-Awdl {
    $service = Get-Service $name -ErrorAction SilentlyContinue
    if (-not $service -or $service.Status -eq 'Stopped') { return }
    Stop-Service $name -Force -ErrorAction SilentlyContinue
    try { $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch {
        Get-Process aurora-awdld -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | Stop-Process -Force
        Start-Sleep 1
    }
}

# Where Windows looks for commands. Read and written as it is stored: other entries may have %names% in them
function Set-Path([bool]$there) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
    try {
        $now = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $has = @($now -split ';' | Where-Object { $_.TrimEnd('\') -eq $place }).Count -gt 0
        if ($has -eq $there -or -not $now) { return }
        $new = if ($there) { if ($now.EndsWith(';')) { "$now$place;" } else { "$now;$place" } } else { @($now -split ';' | Where-Object { $_.TrimEnd('\') -ne $place }) -join ';' }
        $key.SetValue('Path', $new, $key.GetValueKind('Path'))
    } finally { $key.Close() }
    # Setting any variable this way tells the programs that run, so a new terminal has the path
    [Environment]::SetEnvironmentVariable('AuroraAwdlPath', $null, 'Machine')
}

Stop-Awdl
# A command that still runs only waits for the service, and its file could not be replaced
Get-Process aurora-awdl -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $place 'aurora-awdl.exe') } | Stop-Process -Force -ErrorAction SilentlyContinue
Get-NetFirewallRule -Name "$name-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Remove) {
    if (Get-Service $name -ErrorAction SilentlyContinue) { & sc.exe delete $name | Out-Null }
    Set-Path $false
    if (Test-Path -LiteralPath $place) { Remove-Item -LiteralPath $place -Recurse -Force }
    # Files that came but could not be saved stay
    $files = Get-ChildItem -LiteralPath (Join-Path $kept 'incoming') -Recurse -File -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $kept) -and -not $files) { Remove-Item -LiteralPath $kept -Recurse -Force }
    exit 0
}

New-Item -ItemType Directory -Force $place | Out-Null
foreach ($file in 'aurora-awdld.exe', 'aurora-awdl.exe') {
    for ($i = 1; ; $i++) { # a virus scanner may still have it open for a moment
        try { Copy-Item -LiteralPath (Join-Path $from $file) $place -Force; break } catch { if ($i -ge 10) { throw }; Start-Sleep -Milliseconds 500 }
    }
}
Set-Path $true
if (-not (Get-Service $name -ErrorAction SilentlyContinue)) {
    New-Service $name "`"$exe`"" -DisplayName 'AWDL file sharing' -StartupType Automatic `
        -Description 'Shares files with iPhones, iPads and Macs nearby. The program AWDL shows it and asks before anything is received.' | Out-Null
}
& sc.exe failure $name reset= 86400 actions= restart/2000/restart/10000/restart/60000 | Out-Null
# Only devices in reach of the radio itself: they have a link-local address
foreach ($protocol in 'TCP', 'UDP') {
    New-NetFirewallRule -Name "$name-$protocol" -DisplayName "AWDL file sharing ($protocol)" -Group 'AWDL' -Program $exe -Direction Inbound `
        -Action Allow -Protocol $protocol -RemoteAddress 'fe80::/10' -Profile Any | Out-Null
}
Start-Service $name
