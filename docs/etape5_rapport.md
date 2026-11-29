# Étape 5 · Rapport HTML et JSON, et commande finale

## Commande finale

```
python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log [--hors-ligne] [--ouvrir]
```

Elle enchaîne les 5 étapes et affiche un résumé de chacune, puis écrit
`output/rapport.html` et `output/rapport.json`. Options : `--rules`, `--cache`,
`--sortie`, `--annee`, `--hors-ligne` (aucun appel réseau), `--ouvrir` (ouvre le rapport).

| Fichier | Rôle |
|---|---|
| `pyhunter/cli.py`, `pyhunter/__main__.py` | Commande principale |
| `pyhunter/reporting/json_report.py` | Contenu du rapport et export JSON |
| `pyhunter/reporting/html_report.py` + `templates/rapport.html` | Page HTML autonome |
| `pyhunter/mitre.py` | Noms, tactiques et liens des techniques MITRE ATT&CK |

## Contenu du rapport

- **Résumé** : nombre d'alertes par sévérité, sévérité maximale, événements analysés, IOC.
- **Alertes** : pour chacune, techniques ATT&CK (liens vers attack.mitre.org), groupe,
  période, mesure et seuil, comptes / ports / domaines, escalade, preuves.
- **Correspondance MITRE ATT&CK** : technique, nom, tactique, alertes concernées.
- **IOC** : statut et verdict de l'enrichissement.
- **Chronologie** de l'attaque : début et fin de chaque alerte, escalade.
- **Règles appliquées**.

Le JSON contient les mêmes informations pour un traitement automatique.
Toutes les valeurs du HTML sont échappées (`html.escape`) : un nom de domaine
piégé ne peut pas injecter de code dans la page.

## Validation

`tests/test_rapport.py` : 8 tests (résumé, MITRE, chronologie avec escalade, JSON valide,
HTML complet, échappement, pipeline complet, erreur sans fichier). **73 tests au total.**
