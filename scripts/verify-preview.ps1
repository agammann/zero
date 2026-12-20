param([Parameter(Mandatory=$true)][string]$Executable, [Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference = 'Stop'

# Read only the launched process's visible MessageBoxW and its static text.
if (!('ZeroPreviewDialog' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ZeroPreviewDialog {
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern int GetClassName(IntPtr hwnd, StringBuilder name, int size);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint msg, UIntPtr size,
        StringBuilder buffer, uint flags, uint timeout, out UIntPtr result);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);

    static bool Visible(IntPtr hwnd, int id) {
        uint pid;
        return hwnd != IntPtr.Zero && GetWindowThreadProcessId(hwnd, out pid) != 0
            && pid == id && IsWindowVisible(hwnd);
    }

    static string ReadText(IntPtr hwnd) {
        var buffer = new StringBuilder(4096);
        UIntPtr result;
        const uint WM_GETTEXT = 0x000D, SMTO_ABORTIFHUNG = 2;
        if (SendMessageTimeout(hwnd, WM_GETTEXT, (UIntPtr)4096u, buffer,
                SMTO_ABORTIFHUNG, 1000, out result) == IntPtr.Zero)
            throw new TimeoutException("Could not read preview text.");
        return buffer.ToString();
    }

    static void RequirePreview(IntPtr hwnd, int id) {
        var cls = new StringBuilder(64);
        if (!Visible(hwnd, id) || GetClassName(hwnd, cls, cls.Capacity) == 0
            || cls.ToString() != "#32770" || ReadText(hwnd) != "Zero selection preview")
            throw new InvalidOperationException("Expected a visible Zero selection preview dialog.");
    }

    public static string Body(IntPtr hwnd, int id) {
        RequirePreview(hwnd, id);
        IntPtr child = IntPtr.Zero;
        while ((child = FindWindowEx(hwnd, child, "Static", null)) != IntPtr.Zero) {
            if (!Visible(child, id)) continue;
            string text = ReadText(child);
            if (text.StartsWith("Selected files:", StringComparison.Ordinal)) return text;
        }
        throw new InvalidOperationException("Missing visible selection text.");
    }

    public static void Close(IntPtr hwnd, int id) {
        RequirePreview(hwnd, id);
        const uint WM_CLOSE = 0x0010;
        if (!PostMessage(hwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero))
            throw new InvalidOperationException("Could not close preview.");
    }
}
'@
}

$fixture = Join-Path $Root ("Zero fictional preview " + [Guid]::NewGuid().ToString('N'))
$folder = Join-Path $fixture 'Moon Maps'
$nested = Join-Path $folder 'West Ridge'
New-Item -ItemType Directory -Path $fixture | Out-Null
New-Item -ItemType Directory -Path $nested | Out-Null
$first = Join-Path $folder 'Atlas notes.txt'
$second = Join-Path $nested 'Crater list.txt'
[IO.File]::WriteAllText($first, 'Fictional atlas')
[IO.File]::WriteAllText($second, 'Fictional craters')

function Get-PreviewInventory {
    Get-ChildItem -LiteralPath $fixture -Force -Recurse | Sort-Object FullName | ForEach-Object {
        if ($_.PSIsContainer) { "Directory $($_.FullName)" }
        else { "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) $($_.FullName)" }
    }
}

function Test-BarePath([string]$Path, [string[]]$Expected) {
    $before = @(Get-PreviewInventory)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.WorkingDirectory = $fixture
    $start.UseShellExecute = $false
    $start.EnvironmentVariables['LOCALAPPDATA'] = $fixture
    $start.Arguments = '"' + $Path + '"'
    $process = [Diagnostics.Process]::Start($start)
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            if ($process.WaitForExit(50)) { throw "Exited before preview for $Path" }
            $process.Refresh()
            $window = $process.MainWindowHandle
            if ($timer.Elapsed.TotalSeconds -ge 15) { throw "No visible preview for $Path" }
        } while ($window -eq [IntPtr]::Zero)

        $body = [ZeroPreviewDialog]::Body($window, $process.Id).Replace("`r", '')
        $sections = $body -split "`n`n"
        $summary = "Selected files: $($Expected.Count)`n" +
            "Select up to 32 files or folders. Folders include nested files.`n" +
            "Preview limit: 15 file paths. Files omitted from preview: 0"
        if ($sections.Count -ne 4 -or $sections[0] -cne $summary -or
            $sections[1] -cne ($Expected -join "`n") -or
            !$sections[3].StartsWith('Preview only. No file was encrypted or deleted.')) {
            throw "Unexpected preview for $Path`n$body"
        }
        [ZeroPreviewDialog]::Close($window, $process.Id)
        if (!$process.WaitForExit(10000) -or $process.ExitCode -ne 0) {
            throw "Preview did not exit normally for $Path"
        }
        if (Compare-Object $before @(Get-PreviewInventory) -CaseSensitive) {
            throw "Preview changed the fixture for $Path"
        }
    } finally {
        try {
            if (!$process.HasExited) {
                $process.Kill()
                $null = $process.WaitForExit(5000)
            }
        } finally { $process.Dispose() }
    }
}

Test-BarePath $first @($first)
Test-BarePath $folder @($first, $second)
