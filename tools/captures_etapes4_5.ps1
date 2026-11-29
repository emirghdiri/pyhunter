# Prend automatiquement les captures d'écran des étapes 4 et 5 (17 à 22)
# Résultat : dossier captures\ à la racine du projet. Durée : environ 2 minutes.
$ErrorActionPreference = "Continue"
$racine = Split-Path $PSScriptRoot -Parent
$capture = Join-Path $PSScriptRoot "capture.ps1"
$dossierCaptures = Join-Path $racine "captures"
New-Item -ItemType Directory -Force -Path $dossierCaptures | Out-Null
Set-Location $racine

$py = if (Test-Path "$racine\venv\Scripts\python.exe") { "venv\Scripts\python.exe" } else { "python" }

function Capturer($nom, $delai) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $capture -Name $nom -Delay $delai
}
function Terminal($commande) {
    Start-Process conhost.exe -ArgumentList "powershell.exe -NoExit -Command `"cd '$racine'; $commande`"" -WindowStyle Maximized -PassThru
}
$shell = New-Object -ComObject Shell.Application
function ToutReduire { $shell.MinimizeAll(); Start-Sleep 2 }
function Etape($nom, $commande, $delai) {
    ToutReduire
    $p = Terminal $commande
    Capturer $nom $delai
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}
function Ligne($texte) { "Write-Host 'PS> $texte' -ForegroundColor Yellow" }

& $py data\generate_data.py | Out-Null
# On repart d'un cache vide pour 8.8.8.8 et google.com, afin de montrer l'appel à l'API puis le cache
Remove-Item "$racine\cache\ip_8.8.8.8.json", "$racine\cache\domaine_google.com.json" -ErrorAction SilentlyContinue
Start-Sleep 3

# 17 - Enrichissement des IOC du scénario
Etape "17_enrichissement_scenario" ((Ligne "python -m pyhunter.enrichment --pcap data\attack.pcap --authlog data\auth.log") + "; & $py -m pyhunter.enrichment --pcap data\attack.pcap --authlog data\auth.log") 8

# 18 - API puis cache, puis mode hors ligne (sur des IOC publics)
$c18 = (Ligne "python -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc domaine:google.com     # 1er appel") +
       "; & $py -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc domaine:google.com; Write-Host ''; " +
       (Ligne "python -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc domaine:google.com     # 2e appel") +
       "; & $py -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc domaine:google.com; Write-Host ''; " +
       (Ligne "python -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc ip:1.1.1.1 --hors-ligne") +
       "; & $py -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc ip:1.1.1.1 --hors-ligne"
Etape "18_enrichissement_api_cache" $c18 45

# 19 - Pipeline complet
Etape "19_pipeline_complet" ((Ligne "python -m pyhunter --pcap data\attack.pcap --authlog data\auth.log") + "; & $py -m pyhunter --pcap data\attack.pcap --authlog data\auth.log") 10

# 20 - Rapport HTML (capture de la page entière avec le navigateur Edge ou Chrome, sans fenêtre)
$navigateurs = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                 "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
                 "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                 "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
$navigateur = $navigateurs | Where-Object { Test-Path $_ } | Select-Object -First 1
$html = Join-Path $racine "output\rapport.html"
if ($navigateur -and (Test-Path $html)) {
    $url = ([Uri]$html).AbsoluteUri
    $profil = Join-Path $env:TEMP "pyhunter_capture_navigateur"
    & $navigateur --headless=new --disable-gpu --hide-scrollbars --no-first-run "--user-data-dir=$profil" `
        --window-size=1366,2450 "--screenshot=$dossierCaptures\20_rapport_html.png" $url | Out-Null
    Start-Sleep 5
}

# 21 - Rapport JSON (début du fichier)
Etape "21_rapport_json" ((Ligne "Get-Content output\rapport.json") + "; Get-Content output\rapport.json -Encoding UTF8 -TotalCount 48") 5

# 22 - Tous les tests
Etape "22_pytest_tous" ((Ligne "python -m pytest -q") + "; & $py -m pytest -q") 14

Start-Process explorer.exe $dossierCaptures
