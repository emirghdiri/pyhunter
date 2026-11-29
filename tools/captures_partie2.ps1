# Prend automatiquement les captures d'écran de la partie 2 (étape 1 : ingestion)
$ErrorActionPreference = "Continue"
$racine = Split-Path $PSScriptRoot -Parent
$capture = Join-Path $PSScriptRoot "capture.ps1"
Set-Location $racine

function Capturer($nom, $delai) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $capture -Name $nom -Delay $delai
}
function Terminal($commande) {
    Start-Process conhost.exe -ArgumentList "powershell.exe -NoExit -Command `"cd $racine; $commande`"" -WindowStyle Maximized -PassThru
}
$shell = New-Object -ComObject Shell.Application
function ToutReduire { $shell.MinimizeAll(); Start-Sleep 2 }
function Etape($nom, $commande, $delai) {
    ToutReduire
    $p = Terminal "Write-Host 'PS> $commande' -ForegroundColor Yellow; $commande"
    Capturer $nom $delai
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}

# Régénère les données (version corrigée du script)
python data\generate_data.py | Out-Null
Start-Sleep 6   # laisse disparaître les notifications

Etape "06_ingestion_pcap"    "python -m pyhunter.ingestion --pcap data\attack.pcap" 8
Etape "07_ingestion_authlog" "python -m pyhunter.ingestion --authlog data\auth.log" 6
Etape "08_pytest_ingestion"  "python -m pytest tests\test_ingestion.py" 12
Etape "09_code_regex_authlog" "Get-Content pyhunter\ingestion\authlog_reader.py -Encoding UTF8 -TotalCount 30" 4

Start-Process explorer.exe (Join-Path $racine "captures")
