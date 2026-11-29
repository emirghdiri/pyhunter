"""
PyHunter - Étape 0 : génération des données synthétiques de laboratoire.

Ce script FABRIQUE trois fichiers de traces contenant une attaque simulée :
  - data/attack.pcap   : capture réseau (paquets créés avec scapy, jamais envoyés)
  - data/auth.log      : journal d'authentification SSH au format syslog Linux
  - data/security.evtx : journal de sécurité Windows (format binaire .evtx)

Il écrit aussi data/ground_truth.json : la liste des attaques cachées dans
les fichiers (la "réponse attendue"), utilisée plus tard par les tests pytest.

Aucun paquet n'est émis sur le réseau : les paquets sont construits en mémoire
puis écrits dans un fichier avec wrpcap(). Toutes les adresses IP sont des
adresses privées (10.0.0.0/8) ou réservées à la documentation (RFC 5737), et
les domaines utilisent le TLD réservé ".test" (RFC 2606).

Usage :  python data/generate_data.py
"""

import json
import random
import string
from datetime import datetime, timezone
from pathlib import Path

from datetime import timedelta

from evtx_writer import EcrivainEvtx
from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, wrpcap

# --------------------------------------------------------------------------
# Paramètres du scénario
# --------------------------------------------------------------------------
SEED = 42                      # graine fixe : mêmes fichiers à chaque exécution
random.seed(SEED)

VICTIME = "10.0.0.10"          # serveur Linux compromis (hostname "srv-web01")
HOSTNAME = "srv-web01"
ATTAQUANT = "10.0.0.66"        # machine de l'attaquant dans le labo
UTILISATEUR_LEGIT = "10.0.0.20"  # poste d'un administrateur légitime
DNS_INTERNE = "10.0.0.1"       # résolveur DNS du labo
SITES_WEB = ["203.0.113.10", "203.0.113.25", "198.51.100.7"]  # RFC 5737
DOMAINES_NORMAUX = ["www.ubuntu.test", "security.ubuntu.test", "api.github.test",
                    "pypi.test", "cdn.jsdelivr.test", "ntp.lab.test"]
DOMAINE_C2 = "lab-c2.test"     # domaine de commande et contrôle (C2) de l'attaquant
SERVEUR_WIN = "WIN-SRV01.lab.test"  # serveur Windows du labo (10.0.0.30), Bureau à distance ouvert
DOMAINE_WIN = "LAB"

DEBUT = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)
T0 = DEBUT.timestamp()         # 09:00:00

# Moments clés de l'attaque (secondes après 09:00:00)
T_SCAN = 5 * 60                # 09:05:00 scan de ports
T_BRUTE = 7 * 60               # 09:07:00 brute force SSH
T_SUCCES = 8 * 60 + 10         # 09:08:10 connexion réussie de l'attaquant
T_DNS_C2 = 15 * 60             # 09:15:00 balises DNS vers le C2
T_RDP = 20 * 60                # 09:20:00 brute force RDP sur le serveur Windows

DOSSIER = Path(__file__).resolve().parent
MAC_VICTIME = "08:00:27:aa:00:10"
MAC_ATTAQUANT = "08:00:27:bb:00:66"
MAC_PASSERELLE = "08:00:27:cc:00:01"


def horodater(paquet, secondes):
    """Fixe l'heure de capture d'un paquet (secondes après 09:00:00)."""
    paquet.time = T0 + secondes
    return paquet


def eth(src_ip):
    """Couche Ethernet cohérente avec l'IP source."""
    if src_ip == VICTIME:
        return Ether(src=MAC_VICTIME, dst=MAC_PASSERELLE)
    if src_ip == ATTAQUANT:
        return Ether(src=MAC_ATTAQUANT, dst=MAC_VICTIME)
    return Ether(src=MAC_PASSERELLE, dst=MAC_VICTIME)


# --------------------------------------------------------------------------
# 1) Trafic réseau normal (bruit de fond)
# --------------------------------------------------------------------------
def trafic_normal():
    paquets = []
    # Requêtes DNS légitimes + réponses, réparties sur 20 minutes
    for _ in range(40):
        t = random.uniform(0, 20 * 60)
        nom = random.choice(DOMAINES_NORMAUX)
        sport = random.randint(30000, 60000)
        qid = random.randint(1, 65535)
        req = eth(VICTIME) / IP(src=VICTIME, dst=DNS_INTERNE) / UDP(sport=sport, dport=53) / \
            DNS(id=qid, rd=1, qd=DNSQR(qname=nom))
        rep = eth(DNS_INTERNE) / IP(src=DNS_INTERNE, dst=VICTIME) / UDP(sport=53, dport=sport) / \
            DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=nom),
                an=DNSRR(rrname=nom, ttl=300, rdata=random.choice(SITES_WEB)))
        paquets += [horodater(req, t), horodater(rep, t + 0.02)]

    # Connexions HTTPS sortantes (poignée de main TCP complète)
    for _ in range(30):
        t = random.uniform(0, 20 * 60)
        serveur = random.choice(SITES_WEB)
        sport = random.randint(30000, 60000)
        syn = eth(VICTIME) / IP(src=VICTIME, dst=serveur) / TCP(sport=sport, dport=443, flags="S", seq=1000)
        synack = eth(serveur) / IP(src=serveur, dst=VICTIME) / TCP(sport=443, dport=sport, flags="SA", seq=5000, ack=1001)
        ack = eth(VICTIME) / IP(src=VICTIME, dst=serveur) / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=5001)
        paquets += [horodater(syn, t), horodater(synack, t + 0.03), horodater(ack, t + 0.031)]

    # Session SSH légitime de l'administrateur à 09:02 (poignée de main complète)
    sport = 52000
    syn = eth(UTILISATEUR_LEGIT) / IP(src=UTILISATEUR_LEGIT, dst=VICTIME) / TCP(sport=sport, dport=22, flags="S", seq=1000)
    synack = eth(VICTIME) / IP(src=VICTIME, dst=UTILISATEUR_LEGIT) / TCP(sport=22, dport=sport, flags="SA", seq=8000, ack=1001)
    ack = eth(UTILISATEUR_LEGIT) / IP(src=UTILISATEUR_LEGIT, dst=VICTIME) / TCP(sport=sport, dport=22, flags="A", seq=1001, ack=8001)
    paquets += [horodater(syn, 120), horodater(synack, 120.01), horodater(ack, 120.02)]
    return paquets


# --------------------------------------------------------------------------
# 2) Scan de ports (MITRE ATT&CK T1046) : SYN vers les ports 1 à 1024
# --------------------------------------------------------------------------
PORTS_OUVERTS = {22, 80}


def scan_de_ports():
    paquets = []
    sport = 44444
    for port in range(1, 1025):
        t = T_SCAN + port * 0.005          # 1024 ports en ~5 secondes
        syn = eth(ATTAQUANT) / IP(src=ATTAQUANT, dst=VICTIME) / TCP(sport=sport, dport=port, flags="S")
        paquets.append(horodater(syn, t))
        # Réponse de la victime : SYN/ACK si le port est ouvert, RST/ACK sinon
        flags = "SA" if port in PORTS_OUVERTS else "RA"
        rep = eth(VICTIME) / IP(src=VICTIME, dst=ATTAQUANT) / TCP(sport=port, dport=sport, flags=flags)
        paquets.append(horodater(rep, t + 0.001))
    return paquets


# --------------------------------------------------------------------------
# 3) Connexions SSH du brute force, vues côté réseau
# --------------------------------------------------------------------------
def brute_force_reseau(n_tentatives):
    paquets = []
    for i in range(n_tentatives + 1):       # +1 : la connexion réussie
        t = T_BRUTE + i * 1.5 if i < n_tentatives else T_SUCCES
        sport = 51000 + i * 2
        syn = eth(ATTAQUANT) / IP(src=ATTAQUANT, dst=VICTIME) / TCP(sport=sport, dport=22, flags="S")
        synack = eth(VICTIME) / IP(src=VICTIME, dst=ATTAQUANT) / TCP(sport=22, dport=sport, flags="SA")
        paquets += [horodater(syn, t), horodater(synack, t + 0.001)]
    return paquets


# --------------------------------------------------------------------------
# 4) DNS suspect (MITRE ATT&CK T1071.004) : sous-domaines aléatoires vers le C2
# --------------------------------------------------------------------------
def nom_aleatoire(longueur=16):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=longueur))


def dns_suspect(n_requetes=20):
    paquets, domaines = [], []
    for i in range(n_requetes):
        t = T_DNS_C2 + i * 30               # une balise toutes les 30 s
        nom = f"{nom_aleatoire()}.{DOMAINE_C2}"
        domaines.append(nom)
        sport = random.randint(30000, 60000)
        req = eth(VICTIME) / IP(src=VICTIME, dst=DNS_INTERNE) / UDP(sport=sport, dport=53) / \
            DNS(id=random.randint(1, 65535), rd=1, qd=DNSQR(qname=nom, qtype="TXT"))
        paquets.append(horodater(req, t))
    return paquets, domaines


# --------------------------------------------------------------------------
# 5) Journal d'authentification SSH (auth.log, format syslog Ubuntu)
# --------------------------------------------------------------------------
def ligne_syslog(secondes, pid, message, programme="sshd"):
    d = datetime.fromtimestamp(T0 + secondes, tz=timezone.utc)
    return f"{d:%b} {d.day:>2} {d:%H:%M:%S} {HOSTNAME} {programme}[{pid}]: {message}"


def journal_auth(n_tentatives):
    lignes = []
    pid = 2100

    # Activité normale : CRON, sudo et connexion légitime de l'admin
    for minute in (0, 10, 20):
        lignes.append((minute * 60, ligne_syslog(minute * 60, 1500 + minute, "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)", "CRON")))
    lignes.append((118, ligne_syslog(118, 2050, f"Failed password for ahmed from {UTILISATEUR_LEGIT} port 52000 ssh2")))  # faute de frappe
    lignes.append((120, ligne_syslog(120, 2051, f"Accepted password for ahmed from {UTILISATEUR_LEGIT} port 52000 ssh2")))
    lignes.append((120.1, ligne_syslog(120.1, 2051, "pam_unix(sshd:session): session opened for user ahmed(uid=1000) by (uid=0)")))
    lignes.append((180, ligne_syslog(180, 2060, "ahmed : TTY=pts/0 ; PWD=/home/ahmed ; USER=root ; COMMAND=/usr/bin/apt update", "sudo")))

    # Brute force : l'attaquant essaie des comptes courants
    comptes = ["root", "admin", "ubuntu", "test", "oracle"]
    for i in range(n_tentatives):
        t = T_BRUTE + i * 1.5
        compte = comptes[i % len(comptes)]
        port = 51000 + i * 2
        if compte in ("test", "oracle"):
            msg = f"Failed password for invalid user {compte} from {ATTAQUANT} port {port} ssh2"
        else:
            msg = f"Failed password for {compte} from {ATTAQUANT} port {port} ssh2"
        lignes.append((t, ligne_syslog(t, pid + i, msg)))

    # Succès : le mot de passe de "admin" est trouvé (MITRE T1078)
    port = 51000 + n_tentatives * 2
    lignes.append((T_SUCCES, ligne_syslog(T_SUCCES, pid + 99, f"Accepted password for admin from {ATTAQUANT} port {port} ssh2")))
    lignes.append((T_SUCCES + 0.1, ligne_syslog(T_SUCCES + 0.1, pid + 99, "pam_unix(sshd:session): session opened for user admin(uid=1001) by (uid=0)")))

    lignes.sort(key=lambda x: x[0])
    return [l for _, l in lignes]


# --------------------------------------------------------------------------
# 6) Journal de sécurité Windows (security.evtx) : brute force RDP (T1110)
# --------------------------------------------------------------------------
def journal_windows(n_tentatives=25):
    w = EcrivainEvtx()

    def quand(secondes):
        return DEBUT + timedelta(seconds=secondes)

    # Bruit normal : ouvertures de session du système (services) toutes les 5 minutes
    for minute in range(0, 31, 5):
        w.ajouter(4624, quand(minute * 60 + 1), SERVEUR_WIN, {
            "SubjectUserSid": "S-1-5-18", "SubjectUserName": "WIN-SRV01$",
            "TargetUserName": "SYSTEM", "TargetDomainName": "NT AUTHORITY",
            "TargetUserSid": "S-1-5-18", "TargetLogonId": "0x3e7", "LogonType": "5", "LogonProcessName": "Advapi",
            "SubjectDomainName": DOMAINE_WIN, "SubjectLogonId": "0x3e7", "ElevatedToken": "%%1842",
            "ProcessId": "0x2a4", "ProcessName": "C:\\Windows\\System32\\services.exe",
            "AuthenticationPackageName": "Negotiate", "WorkstationName": "-",
            "IpAddress": "-", "IpPort": "-"})

    # Administrateur légitime : faute de frappe puis connexion RDP à 09:03, déconnexion à 09:12
    commun = {"TargetUserName": "ahmed", "TargetDomainName": DOMAINE_WIN, "LogonType": "10",
              "ProcessId": "0x2b8", "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
              "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate",
              "WorkstationName": "PC-ADMIN", "IpAddress": UTILISATEUR_LEGIT, "IpPort": "53110"}
    w.ajouter(4625, quand(175), SERVEUR_WIN, dict(commun, SubjectUserSid="S-1-0-0",
              Status="0xc000006d", FailureReason="%%2313", SubStatus="0xc000006a"))
    w.ajouter(4624, quand(180), SERVEUR_WIN, dict(commun, SubjectUserSid="S-1-5-18",
              SubjectUserName="WIN-SRV01$", SubjectDomainName=DOMAINE_WIN, SubjectLogonId="0x3e7",
              TargetUserSid="S-1-5-21-3623811015-3361044348-30300820-1104", TargetLogonId="0x2a1f04"))
    w.ajouter(4634, quand(720), SERVEUR_WIN, {"TargetUserSid": "S-1-5-21-3623811015-3361044348-30300820-1104",
              "TargetUserName": "ahmed", "TargetDomainName": DOMAINE_WIN,
              "TargetLogonId": "0x2a1f04", "LogonType": "10"})

    # Attaque : l'attaquant essaie des comptes courants en Bureau à distance, sans succès
    comptes = ["Administrateur", "administrator", "admin", "backup", "svc_sql"]
    existants = {"Administrateur", "admin"}
    for i in range(n_tentatives):
        compte = comptes[i % len(comptes)]
        w.ajouter(4625, quand(T_RDP + i * 2), SERVEUR_WIN, {
            "SubjectUserSid": "S-1-0-0", "TargetUserName": compte, "TargetDomainName": DOMAINE_WIN,
            "Status": "0xc000006d", "FailureReason": "%%2313",
            # 0xc000006a : mauvais mot de passe ; 0xc0000064 : compte inexistant
            "SubStatus": "0xc000006a" if compte in existants else "0xc0000064",
            "LogonType": "10", "LogonProcessName": "User32", "AuthenticationPackageName": "Negotiate",
            "WorkstationName": "KALI", "ProcessId": "0x2b8", "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
            "IpAddress": ATTAQUANT, "IpPort": str(40000 + i * 7)})

    return w.enregistrer(DOSSIER / "security.evtx")


# --------------------------------------------------------------------------
# Programme principal
# --------------------------------------------------------------------------
def main():
    n_tentatives = 30

    paquets = trafic_normal() + scan_de_ports() + brute_force_reseau(n_tentatives)
    paquets_dns, domaines_c2 = dns_suspect()
    paquets += paquets_dns
    paquets.sort(key=lambda p: p.time)          # ordre chronologique
    wrpcap(str(DOSSIER / "attack.pcap"), paquets)

    lignes = journal_auth(n_tentatives)
    (DOSSIER / "auth.log").write_text("\n".join(lignes) + "\n", encoding="utf-8")

    n_rdp = 25
    n_evtx = journal_windows(n_rdp)

    def heure(s):
        return datetime.fromtimestamp(T0 + s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    verite = {
        "description": "Attaques volontairement cachées dans les données synthétiques",
        "victime": VICTIME,
        "attaquant": ATTAQUANT,
        "attaques": [
            {"id": "SCAN-001", "type": "scan_de_ports", "source": "attack.pcap",
             "ip_source": ATTAQUANT, "debut": heure(T_SCAN), "ports_testes": 1024,
             "ports_ouverts": sorted(PORTS_OUVERTS), "attack": "T1046"},
            {"id": "BF-001", "type": "brute_force_ssh", "source": "auth.log",
             "ip_source": ATTAQUANT, "debut": heure(T_BRUTE), "echecs": n_tentatives,
             "compte_compromis": "admin", "succes_a": heure(T_SUCCES), "attack": "T1110"},
            {"id": "DNS-001", "type": "dns_suspect", "source": "attack.pcap",
             "ip_source": VICTIME, "debut": heure(T_DNS_C2), "requetes": len(domaines_c2),
             "domaine_c2": DOMAINE_C2, "exemples": domaines_c2[:3], "attack": "T1071.004"},
            {"id": "BF-002", "type": "brute_force_rdp", "source": "security.evtx",
             "ip_source": ATTAQUANT, "machine": SERVEUR_WIN, "debut": heure(T_RDP),
             "echecs": n_rdp, "evenement": 4625, "logon_type": 10, "succes": False, "attack": "T1110"},
        ],
    }
    (DOSSIER / "ground_truth.json").write_text(json.dumps(verite, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[+] attack.pcap       : {len(paquets)} paquets")
    print(f"[+] auth.log          : {len(lignes)} lignes")
    print(f"[+] security.evtx    : {n_evtx} événements Windows")
    print(f"[+] ground_truth.json : {len(verite['attaques'])} attaques cachées")
    print(f"    - Scan de ports   : {ATTAQUANT} -> {VICTIME}, 1024 ports, {heure(T_SCAN)}")
    print(f"    - Brute force SSH : {n_tentatives} échecs puis succès sur 'admin', {heure(T_BRUTE)}")
    print(f"    - DNS suspect     : {len(domaines_c2)} requêtes vers *.{DOMAINE_C2}, {heure(T_DNS_C2)}")
    print(f"    - Brute force RDP : {n_rdp} échecs 4625 sur {SERVEUR_WIN}, {heure(T_RDP)}")


if __name__ == "__main__":
    main()
