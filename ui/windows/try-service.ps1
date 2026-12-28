# SPDX-License-Identifier: GPL-2.0-only
# Looks whether the service and the command work on this Windows: installs them with service.ps1, asks them, updates
# them, and removes them again unless -Keep is given. As an administrator. What it finds goes to out\service.txt.
param([switch]$Keep)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here 'out'
New-Item -ItemType Directory -Force $out | Out-Null
$log = Join-Path $out 'service.txt'
Set-Content -Path $log -Value "$([Environment]::OSVersion.VersionString), as $([Environment]::UserName)" -Encoding UTF8
$script:bad = 0
$name = 'AuroraAwdl'
$place = Join-Path $env:ProgramFiles 'AWDL'
$kept = Join-Path $env:ProgramData 'Aurora AWDL'
$environment = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

function Say($text) { Write-Output $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Check($text, $ok) { if ($ok) { Say "ok     $text" } else { $script:bad++; Say "FAILED $text" } }
function Wait-For([scriptblock]$what, [double]$seconds) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $what)) { if ($time.Elapsed.TotalSeconds -gt $seconds) { return $false }; Start-Sleep -Milliseconds 200 }
    $true
}
# A program with a time limit. Sets $code and $said
function Start-It($program, [string]$words, [int]$seconds) {
    $files = 1, 2 | ForEach-Object { [IO.Path]::GetTempFileName() }
    $time = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process $program $words -PassThru -WindowStyle Hidden -RedirectStandardOutput $files[0] -RedirectStandardError $files[1]
    $null = $p.Handle
    $script:code = if ($p.WaitForExit($seconds * 1000)) { $p.ExitCode } else { $p.Kill(); 'none: it hangs' }
    $script:took = $time.Elapsed.TotalSeconds
    Start-Sleep -Milliseconds 100
    $script:said = ($files | ForEach-Object { Get-Content -LiteralPath $_ -Encoding UTF8 -ErrorAction SilentlyContinue }) -join "`n"
    Remove-Item -LiteralPath $files -Force -ErrorAction SilentlyContinue
}
function Setup($what, [string]$words) {
    Start-It 'powershell.exe' "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $here 'service.ps1')`" $words" 90
    Check ("{0}: code {1}, {2:N1} s" -f $what, $code, $took) ($code -eq 0)
    if ($said) { Say "  $said" }
}
function Ask([string]$words, $wanted, [int]$seconds = 20) {
    Start-It (Join-Path $place 'aurora-awdl.exe') $words $seconds
    Check ("aurora-awdl {0}: code {1}, {2:N1} s" -f $words, $code, $took) ($wanted -contains $code)
    $said -split "`n" | Where-Object { $_ } | ForEach-Object { Say "    $_" }
}
function State { (Get-Service $name -ErrorAction SilentlyContinue).Status }
function Rules { @(Get-NetFirewallRule -Name "$name-*" -ErrorAction SilentlyContinue).Count }
function Stored-Path { $key = Get-Item $environment; "$($key.GetValueKind('Path')): $($key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'))" }

$path = Stored-Path
$had = Test-Path -LiteralPath $kept
if (State) { Say "  it was installed before: $(State)" }

Setup 'install' ''
Check 'the service runs' (Wait-For { (State) -eq 'Running' } 20)
Check "$(Rules) rules of the firewall" ((Rules) -eq 2)
Check 'the path has the command' ((Stored-Path) -split ';' -contains $place)
$service = Get-CimInstance Win32_Service -Filter "Name='$name'"
Say "  it runs as $($service.StartName), starts $($service.StartMode)"
Check 'its pipe is there' (Wait-For { [IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\org.aurora.Awdl1' } 10)

# Whether there is AWDL depends on the Wi-Fi driver, so both answers are right. None may hang or crash
Ask '--version' 0
Ask 'status' 0, 1
Ask 'on' 0, 1 60
Ask 'doctor' 0, 1
Ask 'discover -t 5' 0, 1 40
Ask 'off' 0
$p = Get-Process -Id $service.ProcessId -ErrorAction SilentlyContinue
Check 'it is still the same process' ([bool]$p)
if ($p) {
    $before = $p.TotalProcessorTime.TotalMilliseconds; Start-Sleep 10; $p.Refresh()
    Say ("  private {0:N1} MB, {1} threads, {2:N0} ms of processor time in 10 s" -f ($p.PrivateMemorySize64 / 1MB), $p.Threads.Count, ($p.TotalProcessorTime.TotalMilliseconds - $before))
}

Setup 'update while it runs' ''
Check 'update: the service runs' (Wait-For { (State) -eq 'Running' } 20)
Check 'update: the path has the command once' (@((Stored-Path) -split ';' | Where-Object { $_ -eq $place }).Count -eq 1)
$time = [Diagnostics.Stopwatch]::StartNew()
Stop-Service $name -ErrorAction SilentlyContinue
Check ("it stops, in {0:N1} s" -f $time.Elapsed.TotalSeconds) ((State) -eq 'Stopped')
Ask 'status' 1
Copy-Item -LiteralPath (Join-Path $kept 'service.log') (Join-Path $out 'service.log') -ErrorAction SilentlyContinue

Setup 'remove' '-Remove'
Check 'remove: the service is gone' (Wait-For { -not (State) } 10)
Check 'remove: its files are gone' (-not (Test-Path -LiteralPath $place) -and ($had -or -not (Test-Path -LiteralPath $kept)))
Check 'remove: the rules of the firewall are gone' ((Rules) -eq 0)
Check 'remove: the path is as it was' ((Stored-Path) -eq $path)
if ($Keep) { Setup 'install again' ''; Check 'install again: the service runs' (Wait-For { (State) -eq 'Running' } 20) }
Say "done, $script:bad things failed"
exit $script:bad
