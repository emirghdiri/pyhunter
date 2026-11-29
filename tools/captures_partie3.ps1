# Prend automatiquement les captures d'écran de la partie 3 (étape 2 : normalisation)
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

Start-Sleep 6   # laisse disparaître les notifications

Etape "10_normalisation_resume_json" "python -m pyhunter.normalisation --pcap data\attack.pcap --authlog data\auth.log --json" 8
Etape "11_chronologie_unifiee" "python -m pyhunter.normalisation --pcap data\attack.pcap --authlog data\auth.log --ip 10.0.0.66 --sans-scan --limite 30" 8
Etape "12_pytest_tous" "python -m pytest" 12
Etape "13_code_schema_event" "Get-Content pyhunter\models.py -Encoding UTF8 | Select-Object -Skip 34 -First 21" 4

Start-Process explorer.exe (Join-Path $racine "captures")
