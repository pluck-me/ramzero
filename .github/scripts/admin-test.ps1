# Runs the features that need administrator rights. GitHub's Windows runners are administrators, so
# this is the only place where they are tested. Do not run it on your own PC: it cleans the whole
# system, installs the logon tasks and adds a user.
param([Parameter(Mandatory)] [string] $Bin)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$exe = Join-Path $Bin 'ramzero.exe'
$gui = Join-Path $Bin 'ramzero-gui.exe'

function Check([string] $what, [bool] $ok) {
    if (-not $ok) { throw "FAILED: $what" }
    Write-Host "ok: $what"
}
function WaitFor([string] $what, [scriptblock] $condition) {
    for ($i = 0; $i -lt 50 -and -not (& $condition); $i++) { Start-Sleep -Milliseconds 200 }
    Check $what ([bool] (& $condition))
}
function HasTask([string] $name) { [bool] (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) }

Add-Type -Namespace Win32 -Name User -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr window, System.Text.StringBuilder text, int size);
[DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);

public static bool AnyVisible(string title) {
    var window = IntPtr.Zero;
    while ((window = FindWindowExW(IntPtr.Zero, window, null, null)) != IntPtr.Zero) {
        var text = new System.Text.StringBuilder(300);
        if (IsWindowVisible(window) && GetWindowTextW(window, text, 300) > 0 && text.ToString().Contains(title)) return true;
    }
    return false;
}
'@

# The program that a task starts, if only administrators can change it
function ProtectedProgram([string] $task) {
    $program = (Get-ScheduledTask -TaskName $task).Actions[0].Execute
    $writers = (Get-Acl $program).Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Delete') -and
        $_.IdentityReference -notmatch 'SYSTEM|Administrators|TrustedInstaller'
    }
    Check "$task starts $program, which only administrators can change" `
        ($program.StartsWith($env:ProgramFiles) -and -not $writers)
    $program
}

function NewUser([string] $name) {
    $password = 'Zz!' + [guid]::NewGuid().ToString('N').Substring(0, 9)
    net user $name $password /add | Out-Null
    [pscredential]::new($name, (ConvertTo-SecureString $password -AsPlainText -Force))
}

# Every step of every preset
foreach ($preset in 'safe', 'default', 'gaming', 'full', 'max', 'ultra') {
    $report = & $exe clean --preset $preset --json | ConvertFrom-Json
    $failed = $report.steps | Where-Object { -not $_.succeeded -and -not $_.skipped }
    $failed | ForEach-Object { "  $($_.region): $($_.detail)" }
    Check "clean --preset $preset" (-not $failed -and $report.steps.Count -gt 0)
}

# The logon task and the daemon that it starts
& $exe task install --mode daemon
Check 'task install' (HasTask 'RamZeroElevated')
$cliCopy = ProtectedProgram 'RamZeroElevated'
& $exe task run
WaitFor 'task run starts the daemon' { Get-Process ramzero -ErrorAction SilentlyContinue }
Start-Sleep 3
WaitFor 'the daemon runs without a window' `
    { (Get-Process ramzero -ErrorAction SilentlyContinue) -and -not [Win32.User]::AnyVisible('ramzero.exe') }

# A normal user stops the elevated daemon
$dir = Join-Path $env:PUBLIC 'ramzero-test'
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $exe $dir
$user = NewUser 'ramzerotest'
$stop = Start-Process (Join-Path $dir 'ramzero.exe') -ArgumentList 'daemon --stop' -Credential $user `
    -WorkingDirectory $dir -Wait -PassThru
Check 'daemon --stop as a normal user' ($stop.ExitCode -eq 0)
WaitFor 'the daemon has ended' { -not (Get-Process ramzero -ErrorAction SilentlyContinue) }
& $exe task uninstall
Check 'task uninstall' (-not (HasTask 'RamZeroElevated'))
Check 'its copy is gone' (-not (Test-Path $cliCopy))

# -E in a terminal that is not elevated. The account of the runner always has all rights, so this
# takes another administrator. Windows must not ask, because nobody could answer.
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Check 'Windows elevates without a prompt here' ((Get-ItemProperty $policy).ConsentPromptBehaviorAdmin -eq 0)
$admin = NewUser 'ramzeroadmin'
net localgroup Administrators ramzeroadmin /add | Out-Null
icacls $dir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
function AsAdmin([string] $arguments) {
    $process = Start-Process (Join-Path $dir 'ramzero.exe') -ArgumentList $arguments -Credential $admin `
        -LoadUserProfile -WorkingDirectory $dir -Wait -PassThru `
        -RedirectStandardOutput "$dir\out.txt" -RedirectStandardError "$dir\err.txt"
    @{ Code = $process.ExitCode; Text = Get-Content "$dir\out.txt" -Raw; Error = Get-Content "$dir\err.txt" -Raw }
}
$plain = AsAdmin 'doctor --json'
Check 'this terminal is not elevated' (-not ($plain.Text | ConvertFrom-Json).is_elevated)
$copy = AsAdmin '-E doctor --json'
Check '-E runs elevated and its JSON arrives' `
    ($copy.Code -eq 0 -and -not $copy.Error -and ($copy.Text | ConvertFrom-Json).is_elevated)
Set-Content "$dir\broken.toml" '[general'
$failed = AsAdmin '-E --config broken.toml status'
Check '-E passes on the error and the exit code' `
    ($failed.Code -eq 1 -and $failed.Text -match 'Configuration error')

# The startup switch in the menu of the tray app
$WM_COMMAND, $STARTUP_TASK, $EXIT = 0x111, 72, 3
$app = Start-Process $gui -ArgumentList '--minimized' -PassThru
$window = { [Win32.User]::FindWindowExW(0, 0, 'RamZeroGuiWindow', [NullString]::Value) }
WaitFor 'the tray app starts' { (& $window) -ne 0 }
[Win32.User]::PostMessageW((& $window), $WM_COMMAND, $STARTUP_TASK, 0) | Out-Null
WaitFor 'startup switch on' { HasTask 'RamZeroGui' }
$guiCopy = ProtectedProgram 'RamZeroGui'
[Win32.User]::PostMessageW((& $window), $WM_COMMAND, $EXIT, 0) | Out-Null
WaitFor 'the tray app exits' { $app.HasExited }
Check 'exit code of the tray app' ($app.ExitCode -eq 0)

# After an update: the copy runs since the logon, and the user starts a newer version
function Running { @(Get-Process ramzero-gui -ErrorAction SilentlyContinue | ForEach-Object Path) }
Start-ScheduledTask RamZeroGui
WaitFor 'the task starts the copy' { (& $window) -ne 0 -and "$(Running)" -eq $guiCopy }
$newer = Join-Path $dir 'ramzero-gui.exe'
[IO.File]::WriteAllBytes($newer, [IO.File]::ReadAllBytes($gui) + [byte[]] 0)
Start-Process $newer
$IDYES = 6
$question = { [Win32.User]::FindWindowExW(0, 0, '#32770', 'RamZero') }
WaitFor 'the newer version asks to replace the copy' { (& $question) -ne 0 }
Start-Sleep 1
[Win32.User]::PostMessageW((& $question), $WM_COMMAND, $IDYES, 0) | Out-Null
WaitFor 'the newer version runs instead of the old one' { (& $window) -ne 0 -and "$(Running)" -eq $newer }
Check 'the copy is the newer version' ((Get-FileHash $guiCopy).Hash -eq (Get-FileHash $newer).Hash)
Start-Sleep 1
[Win32.User]::PostMessageW((& $window), $WM_COMMAND, $STARTUP_TASK, 0) | Out-Null
WaitFor 'startup switch off' { -not (HasTask 'RamZeroGui') }
WaitFor 'its copy is gone too' { -not (Test-Path (Split-Path (Split-Path $guiCopy))) }
[Win32.User]::PostMessageW((& $window), $WM_COMMAND, $EXIT, 0) | Out-Null
WaitFor 'the newer version exits too' { -not (Running) }
