"""
Commande de test de l'étape d'enrichissement :

  Enrichir les IOC des alertes du scénario :
    python -m pyhunter.enrichment --pcap data/attack.pcap --authlog data/auth.log
  Vérifier des IOC donnés à la main (démonstration de l'API et du cache) :
    python -m pyhunter.enrichment --ioc ip:8.8.8.8 --ioc domaine:google.com
  Sans aucun appel réseau :
    python -m pyhunter.enrichment --ioc ip:8.8.8.8 --hors-ligne
"""

import argparse
import sys

from ..detection import detecter
from ..normalisation import charger_evenements
from .enrichisseur import enrichir, preparer, verifier_ioc
from .virustotal import lire_cle_api

SYMBOLES = {"verifie": "API  ", "cache": "CACHE", "non_applicable": "N/A  ",
            "non_verifie": "-    ", "erreur": "ERR  "}


def afficher(resultats):
    print(f"{'SOURCE':<6} {'TYPE':<8} {'IOC':<22} {'VERDICT':<12} {'DÉTECTIONS':<12} DÉTAIL")
    for r in resultats:
        rep = r["reponse"] or {}
        detections = f"{rep['malveillant']}/{rep['malveillant'] + rep['suspect'] + rep['sain'] + rep['non_detecte']}" \
            if rep.get("trouve") else ""
        contexte = ", ".join(str(x) for x in (rep.get("pays"), rep.get("proprietaire")) if x)
        detail = f"{r['raison']}" + (f" ({contexte})" if contexte else "")
        print(f"{SYMBOLES[r['statut']]:<6} {r['type']:<8} {r['valeur']:<22} {r['verdict'] or '-':<12} "
              f"{detections:<12} {detail}")


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="PyHunter - test de l'enrichissement")
    parser.add_argument("--pcap")
    parser.add_argument("--authlog")
    parser.add_argument("--evtx")
    parser.add_argument("--rules", default="rules")
    parser.add_argument("--annee", type=int, default=None)
    parser.add_argument("--ioc", action="append", default=[],
                        help="IOC à vérifier, ex. ip:8.8.8.8 ou domaine:google.com (répétable)")
    parser.add_argument("--hors-ligne", action="store_true", help="n'appeler aucune API")
    parser.add_argument("--cache", default="cache", help="dossier du cache local")
    args = parser.parse_args(argv)
    if not (args.pcap or args.authlog or args.evtx or args.ioc):
        parser.error("indiquer --pcap/--authlog/--evtx ou au moins un --ioc")

    print(f"Mode : {'HORS LIGNE' if args.hors_ligne else 'en ligne'} | "
          f"clé API : {'trouvée' if lire_cle_api() else 'absente'} | cache : {args.cache}/\n")

    if args.ioc:
        client, cache = preparer(args.hors_ligne, dossier_cache=args.cache)
        resultats = []
        for texte in args.ioc:
            type_ioc, _, valeur = texte.partition(":")
            if type_ioc not in ("ip", "domaine") or not valeur:
                parser.error(f"IOC mal écrit : {texte!r} (ex. ip:8.8.8.8 ou domaine:google.com)")
            resultats.append(verifier_ioc(type_ioc, valeur, client, cache, args.hors_ligne))
        afficher(resultats)
        return 0

    alertes = detecter(charger_evenements(args.pcap, args.authlog, args.annee, args.evtx), args.rules)
    resultats = enrichir(alertes, hors_ligne=args.hors_ligne, dossier_cache=args.cache)
    print(f"=== {len(alertes)} alerte(s), {len(resultats)} IOC distinct(s) à vérifier ===")
    for a in alertes:
        print(f"  {a.regle_id:<9} IOC : {', '.join(i['valeur'] for i in a.iocs)}")
    print()
    afficher(resultats.values())
    return 0


if __name__ == "__main__":
    sys.exit(main())
