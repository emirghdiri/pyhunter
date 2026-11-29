# Capture d'écran de l'écran principal, enregistrée dans captures\<Name>.png
# Usage : powershell -ExecutionPolicy Bypass -File tools\capture.ps1 -Name 01_terminal -Delay 3
param([string]$Name = "capture", [int]$Delay = 3)

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class Dpi { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }
"@
[Dpi]::SetProcessDPIAware() | Out-Null

Start-Sleep -Seconds $Delay
$dossier = Join-Path (Split-Path $PSScriptRoot -Parent) "captures"
New-Item -ItemType Directory -Force -Path $dossier | Out-Null

$ecran = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$image = New-Object System.Drawing.Bitmap $ecran.Width, $ecran.Height
$g = [System.Drawing.Graphics]::FromImage($image)
$g.CopyFromScreen($ecran.Location, [System.Drawing.Point]::Empty, $ecran.Size)
$image.Save((Join-Path $dossier "$Name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $image.Dispose()
