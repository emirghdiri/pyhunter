# Prend automatiquement les captures d'écran de l'étape 3 (détection)
# Résultat : dossier captures\ à la racine du projet (14 à 16)
$ErrorActionPreference = "Continue"
$racine = Split-Path $PSScriptRoot -Parent
$capture = Join-Path $PSScriptRoot "capture.ps1"
Set-Location $racine

# Utilise le Python de l'environnement virtuel s'il existe
$py = if (Test-Path "$racine\venv\Scripts\python.exe") { "venv\Scripts\python.exe" } else { "python" }

function Capturer($nom, $delai) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $capture -Name $nom -Delay $delai
}
function Terminal($commande) {
    Start-Process conhost.exe -ArgumentList "powershell.exe -NoExit -Command `"cd '$racine'; $commande`"" -WindowStyle Maximized -PassThru
}
$shell = New-Object -ComObject Shell.Application
function ToutReduire { $shell.MinimizeAll(); Start-Sleep 2 }
function Etape($nom, $affiche, $commande, $delai) {
    ToutReduire
    $p = Terminal "Write-Host 'PS> $affiche' -ForegroundColor Yellow; $commande"
    Capturer $nom $delai
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}

& $py data\generate_data.py | Out-Null
Start-Sleep 4

Etape "14_regle_yaml_bruteforce" "Get-Content rules\bruteforce_ssh.yaml" "Get-Content rules\bruteforce_ssh.yaml -Encoding UTF8" 4
Etape "15_detection_alertes" "python -m pyhunter.detection --pcap data\attack.pcap --authlog data\auth.log" "& $py -m pyhunter.detection --pcap data\attack.pcap --authlog data\auth.log" 9
Etape "16_pytest_detection" "python -m pytest tests\test_detection.py" "& $py -m pytest tests\test_detection.py" 12

Start-Process explorer.exe (Join-Path $racine "captures")
