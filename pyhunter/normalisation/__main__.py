"""
Commande de test de l'étape de normalisation :
    python -m pyhunter.normalisation --pcap data/attack.pcap --authlog data/auth.log
    python -m pyhunter.normalisation --pcap data/attack.pcap --authlog data/auth.log --ip 10.0.0.66 --sans-scan
"""

import argparse
import json
import sys
from collections import Counter

from .normalizer import charger_evenements


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="PyHunter - test de la normalisation")
    parser.add_argument("--pcap")
    parser.add_argument("--authlog")
    parser.add_argument("--evtx")
    parser.add_argument("--annee", type=int, default=None)
    parser.add_argument("--ip", help="n'afficher que la chronologie de cette IP source")
    parser.add_argument("--sans-scan", action="store_true",
                        help="masquer les paquets du scan dans la chronologie (lisibilité)")
    parser.add_argument("--limite", type=int, default=25, help="nombre de lignes de chronologie")
    parser.add_argument("--json", action="store_true", help="afficher un Event au format JSON")
    args = parser.parse_args(argv)
    if not (args.pcap or args.authlog or args.evtx):
        parser.error("indiquer au moins --pcap, --authlog ou --evtx")

    evenements = charger_evenements(args.pcap, args.authlog, args.annee, args.evtx)

    print(f"=== Normalisation : {len(evenements)} événements (schéma commun Event) ===")
    print("Par source    :", dict(Counter(e.source for e in evenements)))
    print("Par catégorie :", dict(Counter(e.categorie for e in evenements)))
    print("Par action    :")
    for action, n in Counter(e.action for e in evenements).most_common():
        print(f"  - {action:<22} : {n}")

    if args.json:
        exemple = next((e for e in reversed(evenements) if e.action == "succes"), evenements[0])  # succès de l'attaquant
        print("\nExemple d'Event au format JSON :")
        print(json.dumps(exemple.vers_dict(), indent=2, ensure_ascii=False))
        return 0

    selection = evenements
    if args.ip:
        selection = [e for e in selection if e.ip_src == args.ip]
    if args.sans_scan:
        selection = [e for e in selection
                     if not (e.categorie == "reseau" and e.port_dst not in (22, 3389, None))]
    titre = f"Chronologie unifiée{' de ' + args.ip if args.ip else ''}"
    print(f"\n=== {titre} ({len(selection)} événements, {min(args.limite, len(selection))} affichés) ===")
    print(f"{'HEURE':<8} {'SOURCE':<8} {'CATEGORIE':<16} {'ACTION':<20} {'FLUX':<32} INFO")
    for e in selection[:args.limite]:
        print(e.resume())
    return 0


if __name__ == "__main__":
    sys.exit(main())
