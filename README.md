# PyHunter

Outil en ligne de commande d'analyse de traces (PCAP, auth.log et journaux Windows EVTX) pour détecter,
qualifier et documenter une attaque, sans SIEM.
Module CyberOps · TEK-UP University · 2026-2027.

## Pipeline

```
Ingestion → Normalisation → Détection (règles YAML) → Enrichissement (VirusTotal + cache) → Rapport (HTML/JSON)
```

## Installation (Windows, PowerShell)

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

```powershell
python data/generate_data.py                                         # données synthétiques
python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx --ouvrir
python -m pytest                                                     # 85 tests
```

Le rapport est écrit dans `output/rapport.html` et `output/rapport.json`.
Pour l'enrichissement VirusTotal, placer sa clé dans un fichier `.env` :
`VT_API_KEY=...` (fichier exclu de Git). Sans clé, ou avec `--hors-ligne`,
l'outil fonctionne avec le cache local.

## Étape 0 : générer les données synthétiques

```powershell
python data/generate_data.py
```

Produit `data/attack.pcap`, `data/auth.log`, `data/security.evtx` (journal Windows
au format binaire .evtx, ouvrable dans l'Observateur d'événements) et `data/ground_truth.json`.
Aucun paquet n'est envoyé sur le réseau : les traces sont fabriquées et écrites dans des fichiers.

## Arborescence

| Dossier | Rôle |
|---|---|
| `pyhunter/ingestion/` | Lecture du PCAP, de l'auth.log et de l'EVTX |
| `pyhunter/normalisation/` | Conversion vers un schéma commun |
| `pyhunter/detection/` | Moteur de règles |
| `pyhunter/enrichment/` | VirusTotal, cache local, mode hors ligne |
| `pyhunter/reporting/` | Rapports HTML et JSON |
| `rules/` | Règles de détection YAML |
| `data/` | Données synthétiques de laboratoire |
| `tests/` | Tests pytest |
| `docs/` | Rapport d'analyse et procédure de réponse |
