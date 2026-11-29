"""
Schéma commun de PyHunter : la classe Event.

Toutes les sources (PCAP, auth.log, et plus tard EVTX) sont converties en
objets Event qui ont exactement les mêmes champs. Les règles de détection
travaillent uniquement sur des Event : elles n'ont pas besoin de savoir de
quel fichier vient un événement.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Optional

# Valeurs possibles du champ "categorie"
CATEGORIES = ("reseau", "dns", "authentification", "systeme")

# Valeurs possibles du champ "action"
ACTIONS = (
    # réseau (TCP)
    "tentative_connexion",   # SYN seul : demande d'ouverture de connexion
    "connexion_acceptee",    # SYN/ACK : le port est ouvert
    "connexion_refusee",     # RST : le port est fermé
    "trafic",                # autre paquet TCP/UDP
    # DNS
    "requete_dns",
    # authentification
    "echec",
    "succes",
    "utilisateur_invalide",
    # divers
    "autre",
)


@dataclass
class Event:
    """Un événement normalisé, quelle que soit sa source."""

    horodatage: datetime                 # date et heure en UTC
    source: str                          # fichier d'origine : "pcap" ou "auth.log"
    categorie: str                       # reseau, dns, authentification, systeme
    action: str                          # voir ACTIONS
    ip_src: Optional[str] = None
    ip_dst: Optional[str] = None
    port_src: Optional[int] = None
    port_dst: Optional[int] = None
    protocole: Optional[str] = None      # TCP, UDP, SSH...
    utilisateur: Optional[str] = None
    domaine: Optional[str] = None        # nom DNS demandé
    hote: Optional[str] = None           # machine qui a produit le journal
    details: dict = field(default_factory=dict)   # champs propres à la source
    reference: str = ""                  # ex. "pcap#1234" ou "auth.log#12" (traçabilité)

    def vers_dict(self):
        """Version sérialisable en JSON (date au format ISO 8601)."""
        d = asdict(self)
        d["horodatage"] = self.horodatage.isoformat()
        return d

    def resume(self):
        """Une ligne lisible, pour l'affichage et les rapports."""
        flux = f"{self.ip_src or '-'}"
        if self.port_src:
            flux += f":{self.port_src}"
        flux += f" -> {self.ip_dst or self.hote or '-'}"
        if self.port_dst:
            flux += f":{self.port_dst}"
        extra = self.domaine or (f"user={self.utilisateur}" if self.utilisateur else "")
        return (f"{self.horodatage:%H:%M:%S} {self.source:<8} {self.categorie:<16} "
                f"{self.action:<20} {flux:<32} {extra}")


# Ordre des sévérités, de la plus faible à la plus forte
ORDRE_SEVERITE = {"basse": 1, "moyenne": 2, "haute": 3, "critique": 4}


@dataclass
class Alerte:
    """Résultat d'une règle de détection déclenchée (produit par l'étape 3)."""

    regle_id: str                        # ex. "BF-001"
    titre: str
    description: str
    severite: str                        # basse, moyenne, haute, critique
    attack: list                         # techniques MITRE ATT&CK, ex. ["T1110", "T1078"]
    groupe: dict                         # ce qui a été regroupé, ex. {"ip_src": "10.0.0.66"}
    debut: datetime
    fin: datetime
    nombre_evenements: int               # événements concernés par l'alerte
    mesure: str                          # ce qui est mesuré, ex. "port_dst distincts"
    valeur: int                          # valeur maximale atteinte dans une fenêtre
    seuil: int
    fenetre_s: float
    details: dict = field(default_factory=dict)      # utilisateurs visés, ports, domaines...
    iocs: list = field(default_factory=list)         # indicateurs de compromission
    references: list = field(default_factory=list)   # preuves : "auth.log#12", "pcap#1234"...
    escalade: Optional[str] = None                   # raison de l'aggravation, le cas échéant
    enrichissement: list = field(default_factory=list)  # résultats VirusTotal (étape 4)

    def vers_dict(self):
        d = asdict(self)
        d["debut"] = self.debut.isoformat()
        d["fin"] = self.fin.isoformat()
        return d
