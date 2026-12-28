# Puts this fork in MacFinder's place, or gives the place back.
#   switch.ps1            Win+E and the Windhawk mod "macfinder-instead-of-explorer" open rustyfiles
#   switch.ps1 -Back      both open MacFinder again
# MacFinder itself stays installed. The mod's path is in HKLM: Windows asks for permission once for that part.
#
# Folder\shell and Directory\shell are left alone on purpose: with a command there, SHOpenFolderAndSelectItems starts the program
# and then waits 20 s for an Explorer window. The mod sends folders over without that.
param([switch]$Back, [switch]$ModOnly)
$ErrorActionPreference = "Stop"
$rusty = Join-Path $env:LOCALAPPDATA "Programs\rustyfiles\rustyfiles.exe"
$mac = Join-Path $env:LOCALAPPDATA "Programs\MacFinder\mac-finder.exe"
$target = if ($Back) { $mac } else { $rusty }
if (-not (Test-Path $target)) { throw "Not found: $target" }
$mod = "HKLM:\SOFTWARE\Windhawk\Engine\Mods\local@macfinder-instead-of-explorer"

if (-not $ModOnly) {
    $key = "HKCU:\Software\Classes\CLSID\{52205fd8-5dfb-447d-801a-d0b52f2e83e1}\shell\opennewwindow\command"
    New-Item $key -Force | Out-Null
    Set-ItemProperty $key "(default)" "`"$target`""
    Set-ItemProperty $key "DelegateExecute" ""
    "Win+E -> $target"
}
if (Test-Path $mod) {
    # (by the role, not its name: "Administrators" is called otherwise on a Windows in another language)
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin) {
        # (empty: the mod's own default, MacFinder)
        Set-ItemProperty "$mod\Settings" "finderPath" $(if ($Back) { "" } else { $rusty })
        # Windhawk reads the settings again when this number changes
        $now = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -band 0x7fffffff)
        Set-ItemProperty $mod "SettingsChangeTime" $now -Type DWord
    } elseif ($ModOnly) {
        # this is the copy started for the permission: it never starts another
        throw "No administrator rights"
    } else {
        $switches = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -ModOnly" + $(if ($Back) { " -Back" })
        $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList $switches
        if ($p.ExitCode -ne 0) { throw "The mod's path was not changed ($($p.ExitCode))" }
        "Windhawk mod -> $(if ($Back) { $mac } else { (Get-ItemProperty "$mod\Settings").finderPath })"
    }
}
