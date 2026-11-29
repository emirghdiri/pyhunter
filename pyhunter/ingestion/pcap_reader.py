"""
Ingestion du PCAP : lecture d'une capture réseau avec scapy.

Chaque paquet IP est transformé en un dictionnaire "brut" contenant
uniquement les champs utiles à la détection. La conversion vers le schéma
commun (Event) est faite plus tard, à l'étape de normalisation.
"""

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, PcapReader

PROTOCOLES = {6: "TCP", 17: "UDP", 1: "ICMP"}


def _nom_dns(paquet):
    """Renvoie le nom demandé si le paquet est une REQUÊTE DNS, sinon None."""
    if paquet.haslayer(DNS) and paquet.haslayer(DNSQR) and paquet[DNS].qr == 0:
        nom = paquet[DNSQR].qname
        if isinstance(nom, bytes):
            nom = nom.decode(errors="replace")
        return nom.rstrip(".")
    return None


def paquet_vers_dict(paquet, numero):
    """Extrait les champs utiles d'un paquet scapy. Renvoie None si pas IP."""
    if not paquet.haslayer(IP):
        return None
    ip = paquet[IP]
    enregistrement = {
        "source": "pcap",
        "numero": numero,                       # n° du paquet (comme dans Wireshark)
        "horodatage": datetime.fromtimestamp(float(paquet.time), tz=timezone.utc),
        "ip_src": ip.src,
        "ip_dst": ip.dst,
        "protocole": PROTOCOLES.get(ip.proto, str(ip.proto)),
        "port_src": None,
        "port_dst": None,
        "flags_tcp": None,
        "requete_dns": None,
        "taille": len(paquet),
    }
    if paquet.haslayer(TCP):
        enregistrement["port_src"] = int(paquet[TCP].sport)
        enregistrement["port_dst"] = int(paquet[TCP].dport)
        enregistrement["flags_tcp"] = str(paquet[TCP].flags)   # ex. "S", "SA", "RA"
    elif paquet.haslayer(UDP):
        enregistrement["port_src"] = int(paquet[UDP].sport)
        enregistrement["port_dst"] = int(paquet[UDP].dport)
    enregistrement["requete_dns"] = _nom_dns(paquet)
    return enregistrement


def lire_pcap(chemin):
    """
    Lit un fichier PCAP et renvoie la liste des enregistrements bruts.
    PcapReader lit le fichier paquet par paquet (pas tout en mémoire d'un coup).
    """
    chemin = Path(chemin)
    if not chemin.exists():
        raise FileNotFoundError(f"PCAP introuvable : {chemin}")
    enregistrements = []
    with PcapReader(str(chemin)) as lecteur:
        for numero, paquet in enumerate(lecteur, start=1):
            e = paquet_vers_dict(paquet, numero)
            if e is not None:
                enregistrements.append(e)
    return enregistrements
