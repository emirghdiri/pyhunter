"""
PyHunter : commande principale, qui enchaîne les 5 étapes du pipeline.

    python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log
    python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx
    python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx --hors-ligne --ouvrir
"""

import argparse
import sys
import time
import webbrowser
from collections import Counter
from pathlib import Path

from .detection import charger_regles, detecter
from .enrichment import enrichir
from .ingestion import lire_authlog, lire_evtx, lire_pcap
from .models import ORDRE_SEVERITE
from .normalisation import normaliser
from .reporting import construire, ecrire_html, ecrire_json


def analyser_arguments(argv=None):
    parser = argparse.ArgumentParser(
        prog="pyhunter",
        description="PyHunter : détecter, qualifier et documenter une attaque à partir "
                    "d'une capture réseau et de journaux d'authentification (Linux et Windows), sans SIEM.")
    parser.add_argument("--pcap", help="capture réseau à analyser (.pcap)")
    parser.add_argument("--authlog", help="journal d'authentification Linux (auth.log)")
    parser.add_argument("--evtx", help="journal de sécurité Windows (.evtx)")
    parser.add_argument("--rules", default="rules", help="dossier ou fichier de règles YAML (défaut : rules)")
    parser.add_argument("--annee", type=int, help="année des lignes syslog (défaut : année en cours)")
    parser.add_argument("--hors-ligne", action="store_true", help="aucun appel à VirusTotal (cache seulement)")
    parser.add_argument("--cache", default="cache", help="dossier du cache VirusTotal (défaut : cache)")
    parser.add_argument("--sortie", default="output", help="dossier des rapports (défaut : output)")
    parser.add_argument("--ouvrir", action="store_true", help="ouvrir le rapport HTML dans le navigateur")
    args = parser.parse_args(argv)
    if not (args.pcap or args.authlog or args.evtx):
        parser.error("indiquer au moins --pcap, --authlog ou --evtx")
    return args


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = analyser_arguments(argv)
    debut = time.perf_counter()
    print("PyHunter - analyse de traces sans SIEM\n")

    # 1. Ingestion
    bruts, resume = [], []
    if args.pcap:
        paquets = lire_pcap(args.pcap)
        bruts += paquets
        resume.append(f"{len(paquets)} paquets ({Path(args.pcap).name})")
    if args.authlog:
        lignes = lire_authlog(args.authlog, annee=args.annee)
        bruts += lignes
        resume.append(f"{len(lignes)} lignes ({Path(args.authlog).name})")
    if args.evtx:
        evts = lire_evtx(args.evtx)
        bruts += evts
        resume.append(f"{len(evts)} événements Windows ({Path(args.evtx).name})")
    print(f"[1/5] Ingestion       : {', '.join(resume)}")

    # 2. Normalisation
    evenements = normaliser(bruts)
    print(f"[2/5] Normalisation   : {len(evenements)} événements au format commun Event")

    # 3. Détection
    regles = charger_regles(args.rules)
    alertes = detecter(evenements, regles)
    par_sev = Counter(a.severite for a in alertes)
    detail = ", ".join(f"{par_sev[s]} {s}" for s in sorted(par_sev, key=ORDRE_SEVERITE.get, reverse=True))
    print(f"[3/5] Détection       : {len(regles)} règles -> {len(alertes)} alerte(s)" + (f" ({detail})" if detail else ""))
    for a in alertes:
        print(f"        - [{a.severite.upper():<8}] {a.regle_id:<9} {a.titre} | "
              f"{', '.join(f'{v}' for v in a.groupe.values())} | {', '.join(a.attack)}")

    # 4. Enrichissement
    resultats = enrichir(alertes, hors_ligne=args.hors_ligne, dossier_cache=args.cache)
    statuts = Counter(r["statut"] for r in resultats.values())
    print(f"[4/5] Enrichissement  : {len(resultats)} IOC ({', '.join(f'{n} {s}' for s, n in statuts.items())})"
          f"{' - mode hors ligne' if args.hors_ligne else ''}")

    # 5. Rapport
    sources = [Path(f).name for f in (args.pcap, args.authlog, args.evtx) if f]
    contenu = construire(alertes, evenements, regles, resultats, sources, hors_ligne=args.hors_ligne)
    chemin_json = ecrire_json(contenu, Path(args.sortie) / "rapport.json")
    chemin_html = ecrire_html(contenu, Path(args.sortie) / "rapport.html")
    print(f"[5/5] Rapport         : {chemin_html} et {chemin_json}")
    print(f"\nAnalyse terminée en {time.perf_counter() - debut:.1f} s.")

    if args.ouvrir:
        webbrowser.open(chemin_html.resolve().as_uri())
    return 0
