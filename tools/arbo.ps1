# Affiche l'arborescence du projet (sans venv, __pycache__, .git)
$racine = Split-Path $PSScriptRoot -Parent
$exclus = @("venv", "__pycache__", ".git", ".pytest_cache", "captures")
function Afficher($dossier, $prefixe) {
    $items = Get-ChildItem -LiteralPath $dossier -Force | Where-Object { $exclus -notcontains $_.Name } |
        Sort-Object @{e={-not $_.PSIsContainer}}, Name
    for ($i = 0; $i -lt $items.Count; $i++) {
        $dernier = ($i -eq $items.Count - 1)
        $branche = if ($dernier) { "\-- " } else { "+-- " }
        $nom = if ($items[$i].PSIsContainer) { $items[$i].Name + "/" } else { $items[$i].Name }
        Write-Host ($prefixe + $branche + $nom)
        if ($items[$i].PSIsContainer) {
            $suite = if ($dernier) { "    " } else { "|   " }
            Afficher $items[$i].FullName ($prefixe + $suite)
        }
    }
}
Write-Host "pyhunter/" -ForegroundColor Cyan
Afficher $racine ""
