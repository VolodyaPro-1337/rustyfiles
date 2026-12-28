# Archives open in rustyfiles, without the page in Windows' settings.
#   archives.ps1          Windows' own two archive classes (zip: CompressedFolder, the others: ArchiveFolder) start rustyfiles
#   archives.ps1 -Back    they are Explorer's again, and rustyfiles is offered under "Open with" as before
# Only HKCU\Software\Classes is written; the choices that Windows signs (UserChoice) are not touched.
param([switch]$Back)
$ErrorActionPreference = "Stop"
$exe = Join-Path $env:LOCALAPPDATA "Programs\rustyfiles\rustyfiles.exe"
$classes = "HKCU:\Software\Classes"
$verbs = "CompressedFolder\shell\open", "ArchiveFolder\shell\open"
# (without .zip: it has a choice of its own, CompressedFolder)
$exts = ".7z", ".rar", ".tar", ".tgz", ".txz", ".tzst", ".tbz2", ".gz", ".bz2", ".xz", ".zst"
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public static class Assoc {
  [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)] static extern int AssocQueryString(int f, int s, string a, string e, StringBuilder o, ref int n);
  [DllImport("shell32.dll")] public static extern void SHChangeNotify(int e, uint f, IntPtr a, IntPtr b);
  public static string Command(string ext) { int n = 2048; var b = new StringBuilder(n); return AssocQueryString(0, 1, ext, "open", b, ref n) == 0 ? b.ToString() : "-"; }
}
"@
if (-not $Back -and -not (Test-Path $exe)) { throw "Not found: $exe" }
foreach ($v in $verbs) {
    $key = "$classes\$v\command"
    if ($Back) {
        $now = (Get-ItemProperty $key -ErrorAction SilentlyContinue).'(default)'
        if ($now -like "*rustyfiles.exe*") { Remove-Item "$classes\$v" -Recurse }
    } else {
        New-Item $key -Force | Out-Null
        Set-ItemProperty $key "(default)" "`"$exe`" `"%1`""
        # (empty: beats the machine's own, which would start Explorer)
        Set-ItemProperty $key "DelegateExecute" ""
        # (without it rustyfiles takes the entry for an old version's and removes it at the next start)
        Set-ItemProperty "$classes\$v" "rustyfiles.keep" "1"
    }
}
foreach ($e in $exts) {
    # With two programs on offer and no choice made, Windows asks each time. With ArchiveFolder alone it does not.
    $key = "$classes\$e\OpenWithProgids"
    if ($Back) {
        if (-not (Test-Path $key)) { New-Item $key -Force | Out-Null }
        Set-ItemProperty $key "rustyfiles.Archive" ""
    } elseif (Test-Path $key) {
        Remove-ItemProperty $key "rustyfiles.Archive" -ErrorAction SilentlyContinue
    }
}
[Assoc]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
foreach ($e in @(".zip") + $exts + ".tbz") { "{0,-6} {1}" -f $e, [Assoc]::Command($e) }
