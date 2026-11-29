# Prend automatiquement les captures d'écran de la partie 1 (étape 0)
# Résultat : dossier captures\ à la racine du projet
$ErrorActionPreference = "Continue"
$racine = Split-Path $PSScriptRoot -Parent
$capture = Join-Path $PSScriptRoot "capture.ps1"
Set-Location $racine

function Capturer($nom, $delai) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $capture -Name $nom -Delay $delai
}

function Terminal($commande) {
    # conhost = console classique de Windows, fenêtre agrandie
    Start-Process conhost.exe -ArgumentList "powershell.exe -NoExit -Command `"cd $racine; $commande`"" -WindowStyle Maximized -PassThru
}

$shell = New-Object -ComObject Shell.Application
function ToutReduire { $shell.MinimizeAll(); Start-Sleep 2 }
Start-Sleep 6   # laisse disparaître les notifications

# 1) Arborescence du projet
ToutReduire
$p = Terminal "Write-Host 'PS> .\tools\arbo.ps1' -ForegroundColor Yellow; .\tools\arbo.ps1"
Capturer "01_arborescence_projet" 4
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

# 2) Génération des données synthétiques
ToutReduire
$p = Terminal "Write-Host 'PS> python data\generate_data.py' -ForegroundColor Yellow; python data\generate_data.py"
Capturer "02_generation_donnees" 8
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

# 3) Journal auth.log (affiché dans la console)
ToutReduire
$p = Terminal "Write-Host 'PS> Get-Content data\auth.log' -ForegroundColor Yellow; Get-Content data\auth.log"
Capturer "03_auth_log" 5
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue

# 4) et 5) Capture réseau dans Wireshark
ToutReduire
$wireshark = "C:\Program Files\Wireshark\Wireshark.exe"
if (Test-Path $wireshark) {
    $p = Start-Process $wireshark -ArgumentList "-r `"$racine\data\attack.pcap`" -Y `"ip.src == 10.0.0.66`"" -WindowStyle Maximized -PassThru
    Capturer "04_wireshark_scan_attaquant" 12
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep 2
    $p = Start-Process $wireshark -ArgumentList "-r `"$racine\data\attack.pcap`" -Y `"dns.qry.name contains lab-c2`"" -WindowStyle Maximized -PassThru
    Capturer "05_wireshark_dns_suspect" 12
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}

# Ouvre le dossier des captures à la fin
Start-Process explorer.exe (Join-Path $racine "captures")
