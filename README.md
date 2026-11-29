# PyHunter

Outil en ligne de commande d'analyse de traces (PCAP et auth.log) pour détecter,
qualifier et documenter une attaque, sans SIEM.
Module CyberOps · TEK-UP University · 2026-2027.

## Pipeline

```
Ingestion → Normalisation → Détection (règles YAML) → Enrichissement (VirusTotal + cache) → Rapport (HTML/JSON)
```

## Installation (Windows, PowerShell)

```powershell
py -V:3.12 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Étape 0 : générer les données synthétiques

```powershell
python data/generate_data.py
```

Produit `data/attack.pcap`, `data/auth.log` et `data/ground_truth.json`.
Aucun paquet n'est envoyé sur le réseau : les traces sont fabriquées et écrites dans des fichiers.

## Arborescence

| Dossier | Rôle |
|---|---|
| `pyhunter/ingestion/` | Lecture du PCAP et de l'auth.log |
| `pyhunter/normalisation/` | Conversion vers un schéma commun |
| `pyhunter/detection/` | Moteur de règles |
| `pyhunter/enrichment/` | VirusTotal, cache local, mode hors ligne |
| `pyhunter/reporting/` | Rapports HTML et JSON |
| `rules/` | Règles de détection YAML |
| `data/` | Données synthétiques de laboratoire |
| `tests/` | Tests pytest |
| `docs/` | Rapport d'analyse et procédure de réponse |
