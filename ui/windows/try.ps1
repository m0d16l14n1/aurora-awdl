# SPDX-License-Identifier: GPL-2.0-only
# Shows the interface with made-up devices and keeps pictures and numbers in .\out, in about two minutes. Installs
# nothing. The pictures are of our own windows and a small edge around them, never of the rest of the desktop.
#   powershell -ExecutionPolicy Bypass -File try.ps1
# With -Install it tries install.ps1 instead: install, start as Windows does, update, remove, install. It leaves
# AWDL installed. Where it already is, it first says whether it came up by itself after the login.
param([switch]$Install, [string]$Results)
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = if ($Results) { $Results } else { Join-Path $here 'out' }
$exe = Join-Path $here 'AWDL.exe'
New-Item -ItemType Directory -Force $out | Out-Null
$env:QT_FORCE_STDERR_LOGGING = '1'
$env:QSG_INFO = '1' # says which graphics adapter it uses
$env:AURORA_AWDL_TIMES = '1'
$env:QT_MESSAGE_PATTERN = '%{time process} %{message}' # what takes how long until it is drawn
$log = Join-Path $out 'result.txt'
$script:bad = 0
function Say($text) { Write-Output $text; Add-Content -Path $log -Value $text }
function Bad($text) { $script:bad++; Say "FAILED $text" }
Set-Content $log "Windows $([Environment]::OSVersion.Version), $env:PROCESSOR_ARCHITECTURE"

Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class Desk {
    public struct Box { public int Left, Top, Right, Bottom; }
    delegate bool Each(IntPtr window, IntPtr data);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr data);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Box box);
    [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    static IntPtr Find(int pid, string name) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((window, data) => {
            int owner; GetWindowThreadProcessId(window, out owner);
            if (owner != pid) return true;
            if (name == null) {
                Box box; GetWindowRect(window, out box);
                if (!IsWindowVisible(window) || box.Right - box.Left < 100 || box.Bottom - box.Top < 100) return true;
            } else {
                var text = new StringBuilder(200); GetClassName(window, text, 200);
                if (!text.ToString().Contains(name)) return true;
            }
            found = window;
            return false;
        }, IntPtr.Zero);
        return found;
    }
    // Where the program's window is; all 0 when it has none
    public static Box Window(int pid) {
        Box box = new Box(); IntPtr window = Find(pid, null);
        if (window != IntPtr.Zero) GetWindowRect(window, out box);
        return box;
    }
    public static bool Close(int pid) { return PostMessage(Find(pid, null), 0x10, IntPtr.Zero, IntPtr.Zero); }
    // What Windows tells the program after a click on its icon
    public static bool ClickIcon(int pid) { return PostMessage(Find(pid, "TrayIconMessageWindow"), 0x8065, IntPtr.Zero, (IntPtr)0x400); }
    [StructLayout(LayoutKind.Sequential)] struct Id { public int Size; public IntPtr Window; public int Number; public Guid Guid; }
    [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref Id id, out Box box);
    // Where its icon is, or the arrow that hides it
    public static Box Icon(int pid) {
        Box box = new Box(); Id id = new Id();
        id.Size = Marshal.SizeOf(typeof(Id)); id.Window = Find(pid, "TrayIconMessageWindow");
        if (id.Window != IntPtr.Zero) Shell_NotifyIconGetRect(ref id, out box);
        return box;
    }
    public static int InFront() { int pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid); return pid; }
}
'@
[Desk]::SetProcessDPIAware() | Out-Null
$area = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
Say "screen $($area.Width)x$($area.Height), work area $([System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea)"

function Launch($name, [string[]]$words) {
    $p = Start-Process $exe -ArgumentList $words -PassThru -RedirectStandardError (Join-Path $out "$name.err")
    $null = $p.Handle # without it there is no ExitCode later
    $p
}
function Numbers($name, $p) {
    $p.Refresh()
    if ($p.HasExited) { return }
    Say ("{0}: private {1:N1} MB, working set {2:N1} MB, {3} threads, cpu {4:N0} ms" -f $name, ($p.PrivateMemorySize64 / 1MB),
        ($p.WorkingSet64 / 1MB), $p.Threads.Count, $p.TotalProcessorTime.TotalMilliseconds)
}
function Picture($name, $p) {
    $box = [Desk]::Window($p.Id)
    $front = [Desk]::InFront()
    $who = if ($front -eq $p.Id) { 'it is in front' } else { "in front is $((Get-Process -Id $front -ErrorAction SilentlyContinue).ProcessName)" }
    if ($box.Right -eq 0) { Bad "${name}: no window on the screen, $who"; return }
    $place = [System.Drawing.Rectangle]::Intersect($area,
        [System.Drawing.Rectangle]::FromLTRB($box.Left - 24, $box.Top - 24, $box.Right + 24, $box.Bottom + 24))
    Say "${name}: window $($box.Left),$($box.Top) to $($box.Right),$($box.Bottom), $who"
    $picture = New-Object System.Drawing.Bitmap $place.Width, $place.Height
    $g = [System.Drawing.Graphics]::FromImage($picture)
    $g.CopyFromScreen($place.Left, $place.Top, 0, 0, $picture.Size)
    # A light window on a dark background, or the other way round, cannot be read
    if ($name -match '-(dark|light)$') {
        $wanted = $Matches[1]
        $dots = for ($y = 60; $y -lt $place.Height - 60; $y += 16) { for ($x = 60; $x -lt $place.Width - 60; $x += 16) { $picture.GetPixel($x, $y).GetBrightness() } }
        $middle = @($dots | Sort-Object)[[int]($dots.Count / 2)]
        Say ("{0}: brightness {1:N2}" -f $name, $middle)
        if (($middle -gt 0.5) -ne ($wanted -eq 'light')) { Bad "${name}: the background is not $wanted" }
    }
    $picture.Save((Join-Path $out "screen-$name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $picture.Dispose()
}
function Stop-It($name, $p) {
    if ($p.HasExited) { Bad ("${name}: ended by itself, code 0x{0:X8}" -f $p.ExitCode) } else { $p.Kill(); $p.WaitForExit(3000) | Out-Null }
}

if ($Install) { . (Join-Path $here 'try-install.ps1'); Say "done, $script:bad things failed"; exit $script:bad }

# The first start after a login reads everything from the disk, and Defender looks at it: up to 16 s
$time = [Diagnostics.Stopwatch]::StartNew()
$p = Launch 'cold' @('--demo=main', "--shot=`"$(Join-Path $out 'cold.png')`"")
if ($p.WaitForExit(60000)) { Say ("the first start: {0:N1} s" -f $time.Elapsed.TotalSeconds) } else { Bad 'the first start: hangs'; $p.Kill() }

# 0. One whose popup is closed at once: its memory is looked at in the end, after the 45 s it keeps the window
$closed = Launch 'closed' @('--demo=main', '--popup'); Start-Sleep 3
Numbers 'closed, before' $closed; [Desk]::Close($closed.Id) | Out-Null; $since = [Diagnostics.Stopwatch]::StartNew()

# 1. What the program draws, as it sees it
foreach ($one in @(@('main-light', '--demo=main', '--light'), @('main-dark', '--demo=main', '--dark'), @('offer-dark', '--demo=offer', '--dark'),
                   @('busy-light', '--demo=busy', '--light'), @('settings-light', '--demo=main', '--settings', '--light'))) {
    $name = $one[0]
    $p = Launch $name (@($one[1..9] | Where-Object { $_ }) + "--shot=`"$(Join-Path $out "$name.png")`"")
    if (-not $p.WaitForExit(12000)) { Bad "${name}: hangs"; $p.Kill() }
    elseif ($p.ExitCode -ne 0 -or -not (Test-Path (Join-Path $out "$name.png"))) { Bad ("${name}: no picture, code 0x{0:X8}" -f $p.ExitCode) }
}

# 2. On the real desktop: Mica and acrylic, the popup at the clock
foreach ($one in @(@('popup-dark', '--demo=main', '--popup', '--dark'), @('popup-light', '--demo=main', '--popup', '--light'),
                   @('request', '--demo=offer', '--background'), @('window-dark', '--demo=busy', '--dark'), @('window-light', '--demo=busy', '--light'))) {
    $p = Launch $one[0] @($one[1..9] | Where-Object { $_ }); Start-Sleep 3
    Numbers $one[0] $p; Picture $one[0] $p; Stop-It $one[0] $p
}
# The same popup with Direct3D, and with corners of its own instead of Windows' glass: look, start, memory
$env:QSG_RHI_BACKEND = 'd3d11'
$p = Launch 'direct3d-dark' @('--demo=main', '--popup', '--dark'); Start-Sleep 3
Numbers 'direct3d-dark' $p; Picture 'direct3d-dark' $p; Stop-It 'direct3d-dark' $p
$env:QSG_RHI_BACKEND = $null
$env:AURORA_AWDL_GLASS = '0'
$p = Launch 'plain-dark' @('--demo=main', '--popup', '--dark'); Start-Sleep 3
Numbers 'plain-dark' $p; Picture 'plain-dark' $p; Stop-It 'plain-dark' $p
$env:AURORA_AWDL_GLASS = $null
# What moving things cost: the processor time of five seconds with transfers running
$p = Launch 'moving' @('--demo=busy', '--popup', '--dark'); Start-Sleep 3; $p.Refresh(); $before = $p.TotalProcessorTime.TotalMilliseconds
Start-Sleep 5; $p.Refresh(); Say ("moving: cpu {0:N0} ms in 5 s" -f ($p.TotalProcessorTime.TotalMilliseconds - $before)); Stop-It 'moving' $p

# 3. The icon by the clock: a click opens the popup, the next one closes it
$p = Launch 'icon' @('--demo=main', '--background'); Start-Sleep 3
Numbers 'background' $p
if ([Desk]::Window($p.Id).Right -ne 0) { Bad 'background: it has a window' }
$known = Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' -ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object { $_.ExecutablePath -like '*AWDL.exe' }
Say "Windows knows the icon: $([bool]$known), beside the clock and not behind the arrow: $([bool]($known | Where-Object IsPromoted))"
[Desk]::ClickIcon($p.Id) | Out-Null; Start-Sleep 2; Picture 'click' $p
if ([Desk]::InFront() -eq $p.Id) {
    [Desk]::ClickIcon($p.Id) | Out-Null; Start-Sleep 1
    if ([Desk]::Window($p.Id).Right -ne 0) { Bad 'icon: the second click did not close the popup' }
}
Stop-It 'icon' $p

# 4. One program for each user: a second start hands over, and --quit ends it
$p = Launch 'first' @('--background'); Start-Sleep 2
if ($p.HasExited) { Bad ("first: ended by itself, code 0x{0:X8}" -f $p.ExitCode) }
$time = [Diagnostics.Stopwatch]::StartNew()
$second = Launch 'second' @('--popup'); $second.WaitForExit(6000) | Out-Null
Say "a second start took $($time.ElapsedMilliseconds) ms, ended: $($second.HasExited)"
Start-Sleep 2; Picture 'no-service' $p
$quit = Launch 'quit' @('--quit'); $quit.WaitForExit(6000) | Out-Null
if ($p.WaitForExit(3000)) { Say '--quit works' } else { Bad '--quit does not end it'; $p.Kill() }

# 5. The one from the beginning
while ($since.Elapsed.TotalSeconds -lt 50) { Start-Sleep 1 }
Numbers 'closed, 50 s later' $closed
Stop-It 'closed' $closed

Get-ChildItem $out -Filter *.err | Where-Object Length -gt 0 | ForEach-Object { Say "--- $($_.Name)"; Say (Get-Content $_.FullName -Raw) }
Say "done, $script:bad things failed"
exit $script:bad
