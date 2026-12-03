param(
    [Parameter(Mandatory=$true)][string]$OutPath,
    [string]$ProcessName = "",
    [string]$WindowTitle = "",
    [long]$WindowHandle = 0,
    [int]$Flags = 2
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$source = @'
using System;
using System.Runtime.InteropServices;
public static class WindowCaptureNative {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
}
'@
Add-Type -TypeDefinition $source
$handle = [IntPtr]::Zero
if ($WindowHandle -ne 0) { $handle = [IntPtr]$WindowHandle }
else {
  $candidates = Get-Process | Where-Object { $_.MainWindowHandle -ne 0 }
  if ($ProcessName) { $candidates = $candidates | Where-Object { $_.ProcessName -eq $ProcessName } }
  if ($WindowTitle) { $candidates = $candidates | Where-Object { $_.MainWindowTitle -like "*$WindowTitle*" } }
  $candidate = $candidates | Select-Object -First 1
  if ($candidate) { $handle = $candidate.MainWindowHandle }
}
if ($handle -eq [IntPtr]::Zero -or -not [WindowCaptureNative]::IsWindow($handle)) {
  [Console]::Error.WriteLine('No matching visible application window was found.')
  exit 2
}
$rect = New-Object WindowCaptureNative+RECT
if (-not [WindowCaptureNative]::GetWindowRect($handle, [ref]$rect)) {
  [Console]::Error.WriteLine('Unable to read window bounds.')
  exit 2
}
$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top
if ($width -le 0 -or $height -le 0) {
  [Console]::Error.WriteLine('Window bounds are empty.')
  exit 2
}
$bitmap = New-Object System.Drawing.Bitmap($width, $height)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
try {
  $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
  $parent = Split-Path -Parent $OutPath
  if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  $bitmap.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
  $title = (Get-Process | Where-Object { $_.MainWindowHandle -eq $handle } | Select-Object -First 1 -ExpandProperty MainWindowTitle)
  @{ window_title = [string]$title; window_handle = [long]$handle; width = $width; height = $height } | ConvertTo-Json -Compress
} finally {
  $graphics.Dispose()
  $bitmap.Dispose()
}
