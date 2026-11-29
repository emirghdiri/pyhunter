"""
Commande de test de l'étape d'ingestion :
    python -m pyhunter.ingestion --pcap data/attack.pcap --authlog data/auth.log
    python -m pyhunter.ingestion --evtx data/security.evtx
Affiche un résumé de ce qui a été lu, avec quelques exemples.
"""

import argparse
import sys
from collections import Counter

from .authlog_reader import lire_authlog
from .evtx_reader import lire_evtx
from .pcap_reader import lire_pcap


def titre(texte):
    print(f"\n=== {texte} " + "=" * max(0, 60 - len(texte)))


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")   # accents corrects dans la console Windows
    parser = argparse.ArgumentParser(description="PyHunter - test de l'ingestion")
    parser.add_argument("--pcap", help="fichier de capture réseau (.pcap)")
    parser.add_argument("--authlog", help="journal d'authentification (auth.log)")
    parser.add_argument("--evtx", help="journal Windows (.evtx)")
    parser.add_argument("--annee", type=int, default=None, help="année des lignes syslog")
    args = parser.parse_args(argv)
    if not (args.pcap or args.authlog or args.evtx):
        parser.error("indiquer au moins --pcap, --authlog ou --evtx")
    if args.pcap:
        resume_pcap(args.pcap)
    if args.authlog:
        resume_authlog(args.authlog, args.annee)
    if args.evtx:
        resume_evtx(args.evtx)
    print("\n[OK] Ingestion terminée.")
    return 0


def resume_pcap(chemin):
    paquets = lire_pcap(chemin)
    titre(f"PCAP : {chemin}")
    print(f"Paquets IP lus           : {len(paquets)}")
    if paquets:
        print(f"Période                  : {paquets[0]['horodatage']:%Y-%m-%d %H:%M:%S} -> "
              f"{paquets[-1]['horodatage']:%H:%M:%S} UTC")
    for proto, n in Counter(p["protocole"] for p in paquets).most_common():
        print(f"  - {proto:<5}                : {n}")
    print(f"Requêtes DNS             : {sum(1 for p in paquets if p['requete_dns'])}")
    print(f"Paquets TCP SYN seuls    : {sum(1 for p in paquets if p['flags_tcp'] == 'S')}")
    print("IP sources les plus actives :")
    for ip, n in Counter(p["ip_src"] for p in paquets).most_common(3):
        print(f"  - {ip:<15} : {n} paquets")
    exemple = next((p for p in paquets if p["requete_dns"]), None)
    if exemple:
        print("Exemple d'enregistrement brut (requête DNS) :")
        for k, v in exemple.items():
            print(f"    {k:<12} = {v}")



def resume_authlog(chemin, annee):
    stats = {}
    lignes = lire_authlog(chemin, annee=annee, stats=stats)
    titre(f"auth.log : {chemin}")
    print(f"Lignes analysées         : {len(lignes)} (ignorées : {stats['lignes_ignorees']})")
    for action, n in Counter(l["action"] for l in lignes).most_common():
        print(f"  - {action:<20} : {n}")
    print("Échecs SSH par IP source :")
    for ip, n in Counter(l["ip_src"] for l in lignes if l["action"] == "echec").most_common():
        print(f"  - {ip:<15} : {n}")
    exemple = next((l for l in lignes if l["action"] == "echec"), None)
    if exemple:
        print("Exemple d'enregistrement brut (échec SSH) :")
        for k, v in exemple.items():
            print(f"    {k:<20} = {v}")


def resume_evtx(chemin):
    stats = {}
    evts = lire_evtx(chemin, stats=stats)
    titre(f"EVTX : {chemin}")
    print(f"Événements lus           : {stats['evenements_lus']} (ignorés : {stats['evenements_ignores']})")
    if evts:
        print(f"Période                  : {evts[0]['horodatage']:%Y-%m-%d %H:%M:%S} -> "
              f"{evts[-1]['horodatage']:%H:%M:%S} UTC  (machine : {evts[0]['ordinateur']})")
    for (id_evt, action), n in Counter((e["id_evenement"], e["action"]) for e in evts).most_common():
        print(f"  - {id_evt} {action:<15}  : {n}")
    print("Échecs (4625) par IP source et moyen :")
    for (ip, moyen), n in Counter((e["ip_src"], e["moyen"]) for e in evts if e["action"] == "echec").most_common():
        print(f"  - {ip or '-':<15} {moyen or '?':<6} : {n}")
    exemple = next((e for e in evts if e["action"] == "echec" and e["ip_src"] != "10.0.0.20"), None)
    if exemple:
        print("Exemple d'enregistrement brut (échec 4625) :")
        for k, v in exemple.items():
            print(f"    {k:<15} = {v}")


if __name__ == "__main__":
    sys.exit(main())
