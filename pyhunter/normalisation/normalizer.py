"""
Étape 2 du pipeline : normalisation.

Convertit les enregistrements bruts produits par l'ingestion (PCAP, auth.log, EVTX) (dictionnaires
dont les champs dépendent de la source) en objets Event du schéma commun,
puis les fusionne dans une chronologie unique triée par heure.
"""

import ipaddress
from datetime import timezone

from ..ingestion import lire_authlog, lire_evtx, lire_pcap
from ..models import Event


def _ip_valide(valeur):
    """Renvoie l'IP si elle est valide, sinon None."""
    if not valeur:
        return None
    try:
        return str(ipaddress.ip_address(valeur))
    except ValueError:
        return None


def _en_utc(horodatage):
    """Garantit une date en UTC (une date sans fuseau est considérée comme UTC)."""
    if horodatage.tzinfo is None:
        return horodatage.replace(tzinfo=timezone.utc)
    return horodatage.astimezone(timezone.utc)


def _action_tcp(flags):
    """Traduit les flags TCP en action compréhensible."""
    if not flags:
        return "trafic"
    if "R" in flags:
        return "connexion_refusee"
    if "S" in flags and "A" in flags:
        return "connexion_acceptee"
    if "S" in flags:
        return "tentative_connexion"
    return "trafic"


def normaliser_paquet(brut):
    """Enregistrement brut du PCAP -> Event."""
    if brut.get("requete_dns"):
        categorie, action = "dns", "requete_dns"
    else:
        categorie = "reseau"
        action = _action_tcp(brut.get("flags_tcp")) if brut.get("protocole") == "TCP" else "trafic"
    return Event(
        horodatage=_en_utc(brut["horodatage"]),
        source="pcap",
        categorie=categorie,
        action=action,
        ip_src=_ip_valide(brut.get("ip_src")),
        ip_dst=_ip_valide(brut.get("ip_dst")),
        port_src=brut.get("port_src"),
        port_dst=brut.get("port_dst"),
        protocole=brut.get("protocole"),
        domaine=brut["requete_dns"].lower() if brut.get("requete_dns") else None,
        details={"flags_tcp": brut.get("flags_tcp"), "taille": brut.get("taille")},
        reference=f"pcap#{brut.get('numero')}",
    )


def normaliser_ligne_auth(brut):
    """Enregistrement brut de l'auth.log -> Event."""
    action = brut.get("action", "autre")
    categorie = "authentification" if action != "autre" else "systeme"
    return Event(
        horodatage=_en_utc(brut["horodatage"]),
        source="auth.log",
        categorie=categorie,
        action=action,
        ip_src=_ip_valide(brut.get("ip_src")),
        port_src=brut.get("port_src"),
        port_dst=22 if brut.get("programme") == "sshd" and action != "autre" else None,
        protocole="SSH" if brut.get("programme") == "sshd" else None,
        utilisateur=brut.get("utilisateur"),
        hote=brut.get("machine"),
        details={
            "programme": brut.get("programme"),
            "pid": brut.get("pid"),
            "methode": brut.get("methode"),
            "utilisateur_invalide": brut.get("utilisateur_invalide", False),
            "message": brut.get("message"),
        },
        reference=f"auth.log#{brut.get('numero')}",
    )


def normaliser_evtx(brut):
    """Événement Windows (.evtx) -> Event. LogonType 10 = Bureau à distance (RDP, port 3389)."""
    action = brut.get("action", "autre")
    rdp = brut.get("type_ouverture") == 10
    return Event(
        horodatage=_en_utc(brut["horodatage"]),
        source="evtx",
        categorie="authentification" if action != "autre" else "systeme",
        action=action,
        ip_src=_ip_valide(brut.get("ip_src")),
        port_src=brut.get("port_src"),
        port_dst=3389 if rdp else None,
        protocole="RDP" if rdp else None,
        utilisateur=brut.get("utilisateur"),
        hote=brut.get("ordinateur"),
        details={
            "id_evenement": brut.get("id_evenement"),
            "type_ouverture": brut.get("type_ouverture"),
            "moyen": brut.get("moyen"),
            "domaine_cible": brut.get("domaine_cible"),
            "poste": brut.get("poste"),
            "statut": brut.get("statut"),
            "sous_statut": brut.get("sous_statut"),
        },
        reference=f"evtx#{brut.get('numero')}",
    )


NORMALISEURS = {"pcap": normaliser_paquet, "auth.log": normaliser_ligne_auth, "evtx": normaliser_evtx}


def normaliser(enregistrements):
    """Convertit une liste d'enregistrements bruts (toutes sources) en Event triés par heure."""
    evenements = []
    for brut in enregistrements:
        fonction = NORMALISEURS.get(brut.get("source"))
        if fonction is None:
            raise ValueError(f"Source inconnue : {brut.get('source')!r}")
        evenements.append(fonction(brut))
    evenements.sort(key=lambda e: e.horodatage)
    return evenements


def charger_evenements(pcap=None, authlog=None, annee=None, evtx=None):
    """Raccourci : ingestion + normalisation des fichiers fournis."""
    bruts = []
    if pcap:
        bruts += lire_pcap(pcap)
    if authlog:
        bruts += lire_authlog(authlog, annee=annee)
    if evtx:
        bruts += lire_evtx(evtx)
    return normaliser(bruts)
