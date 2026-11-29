"""
Commande de test de l'étape de détection :
    python -m pyhunter.detection --pcap data/attack.pcap --authlog data/auth.log
    python -m pyhunter.detection --pcap data/attack.pcap --authlog data/auth.log --json
"""

import argparse
import json
import sys

from ..normalisation import charger_evenements
from .engine import detecter
from .regles import charger_regles

ETIQUETTES = {"critique": "CRITIQUE", "haute": "HAUTE", "moyenne": "MOYENNE", "basse": "BASSE"}


def principaux(details, champ, n=5):
    """Texte des valeurs les plus fréquentes d'un champ, ex. 'root (6), admin (6)'."""
    if champ not in details:
        return ""
    d = details[champ]
    valeurs = ", ".join(f"{k} ({v})" for k, v in list(d["principaux"].items())[:n])
    suite = f" ... ({d['distincts']} au total)" if d["distincts"] > n else ""
    return valeurs + suite


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")   # accents corrects dans la console Windows
    parser = argparse.ArgumentParser(description="PyHunter - test de la détection")
    parser.add_argument("--pcap")
    parser.add_argument("--authlog")
    parser.add_argument("--rules", default="rules", help="fichier ou dossier de règles YAML")
    parser.add_argument("--annee", type=int, default=None)
    parser.add_argument("--json", action="store_true", help="afficher les alertes au format JSON")
    args = parser.parse_args(argv)
    if not args.pcap and not args.authlog:
        parser.error("indiquer au moins --pcap ou --authlog")

    regles = charger_regles(args.rules)
    evenements = charger_evenements(args.pcap, args.authlog, args.annee)
    alertes = detecter(evenements, regles)

    if args.json:
        print(json.dumps([a.vers_dict() for a in alertes], indent=2, ensure_ascii=False))
        return 0

    print(f"=== Règles chargées depuis {args.rules} : {len(regles)} ===")
    for r in regles:
        print(f"  {r.id:<9} {r.titre:<42} {r.severite:<8} {', '.join(r.attack):<10} {r.condition_lisible()}")

    print(f"\n=== Détection sur {len(evenements)} événements : {len(alertes)} alerte(s) ===")
    for a in alertes:
        duree = (a.fin - a.debut).total_seconds()
        print(f"\n[{ETIQUETTES[a.severite]}] {a.regle_id} - {a.titre}   (MITRE ATT&CK : {', '.join(a.attack)})")
        print(f"   Groupe     : {', '.join(f'{k} = {v}' for k, v in a.groupe.items())}")
        print(f"   Période    : {a.debut:%H:%M:%S} -> {a.fin:%H:%M:%S} UTC ({duree:.0f} s)")
        total = "" if a.mesure == "événements" else f", {a.nombre_evenements} événements"
        print(f"   Mesure     : {a.valeur} {a.mesure} (seuil {a.seuil} en {a.fenetre_s:g} s){total}")
        if "ip_src" not in a.groupe:
            print(f"   Machine(s) : {principaux(a.details, 'ip_src')}")
        for champ, nom in (("utilisateur", "Comptes   "), ("port_dst", "Ports     "),
                           ("domaine", "Domaines  "), ("ip_dst", "Cibles    ")):
            texte = principaux(a.details, champ, 3 if champ == "domaine" else 5)
            if texte and not (champ == "port_dst" and a.regle_id != "SCAN-001"):
                print(f"   {nom} : {texte}")
        if a.escalade:
            print(f"   Escalade   : {a.escalade}")
        print(f"   Preuves    : {', '.join(a.references[:3])} ... ({len(a.references)} références)")
    return 0


if __name__ == "__main__":
    sys.exit(main())