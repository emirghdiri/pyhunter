"""
Étape 1 du pipeline : lecture des journaux Windows (.evtx).

Un fichier .evtx est binaire : la bibliothèque python-evtx le décode et
fournit chaque événement sous forme de XML. On garde ensuite les événements
d'authentification utiles à la détection :

    4624  ouverture de session réussie      -> action "succes"
    4625  échec d'ouverture de session       -> action "echec"
    4634  fermeture de session               -> action "deconnexion"

Le type d'ouverture de session (LogonType) indique le moyen utilisé :
10 = RemoteInteractive, c'est-à-dire une connexion Bureau à distance (RDP).
"""

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

ACTIONS = {4624: "succes", 4625: "echec", 4634: "deconnexion"}
TYPES_OUVERTURE = {2: "interactive", 3: "reseau", 4: "batch", 5: "service",
                   7: "deverrouillage", 8: "reseau_texte_clair", 10: "rdp", 11: "cache"}


def _date(texte):
    """'2026-11-20 09:20:00+00:00' ou '2026-11-20T09:20:00.0000000Z' -> datetime UTC."""
    texte = texte.replace("T", " ").replace("Z", "+00:00")
    if "." in texte:                                   # fractions de seconde : 6 chiffres max
        avant, apres = texte.split(".", 1)
        chiffres = "".join(c for c in apres if c.isdigit())
        fuseau = apres[len(chiffres):]
        texte = f"{avant}.{chiffres[:6]}{fuseau}"
    date = datetime.fromisoformat(texte)
    return date.replace(tzinfo=timezone.utc) if date.tzinfo is None else date.astimezone(timezone.utc)


def _entier(texte):
    try:
        return int(texte)
    except (TypeError, ValueError):
        return None


def _ip(texte):
    """'-' ou vide -> None (ouverture de session locale sans adresse)."""
    return None if texte in (None, "", "-") else texte


def analyser_evenement(xml, numero=None):
    """Convertit le XML d'un événement Windows en enregistrement brut (dict)."""
    racine = ET.fromstring(xml)
    systeme = racine.find("e:System", NS)
    id_evt = int(systeme.findtext("e:EventID", namespaces=NS))
    donnees = {d.get("Name"): (d.text or "") for d in racine.findall("e:EventData/e:Data", NS)}
    numero = numero or _entier(systeme.findtext("e:EventRecordID", namespaces=NS))
    type_ouverture = _entier(donnees.get("LogonType"))
    port = _entier(donnees.get("IpPort"))
    return {
        "source": "evtx",
        "numero": numero,
        "horodatage": _date(systeme.find("e:TimeCreated", NS).get("SystemTime")),
        "id_evenement": id_evt,
        "action": ACTIONS.get(id_evt, "autre"),
        "ordinateur": systeme.findtext("e:Computer", namespaces=NS),
        "canal": systeme.findtext("e:Channel", namespaces=NS),
        "utilisateur": donnees.get("TargetUserName") or None,
        "domaine_cible": donnees.get("TargetDomainName") or None,
        "ip_src": _ip(donnees.get("IpAddress")),
        "port_src": port if port else None,          # 0 = port non renseigné
        "type_ouverture": type_ouverture,
        "moyen": TYPES_OUVERTURE.get(type_ouverture),
        "poste": donnees.get("WorkstationName") or None,
        "statut": donnees.get("Status") or None,
        "sous_statut": donnees.get("SubStatus") or None,
    }


def lire_evtx(chemin, ids=(4624, 4625, 4634), stats=None):
    """
    Lit un fichier .evtx et renvoie la liste des événements d'authentification
    (dict), triés par heure. `stats` (dict facultatif) reçoit le nombre
    d'événements lus et ignorés.
    """
    try:
        from Evtx.Evtx import Evtx
    except ImportError as erreur:                       # dépendance manquante
        raise ImportError("Lecture EVTX impossible : installer python-evtx "
                          "(pip install python-evtx)") from erreur

    resultats, ignores = [], 0
    with Evtx(str(chemin)) as journal:
        for enregistrement in journal.records():
            brut = analyser_evenement(enregistrement.xml(), enregistrement.record_num())
            if brut["id_evenement"] in ids:
                resultats.append(brut)
            else:
                ignores += 1
    resultats.sort(key=lambda r: r["horodatage"])
    if stats is not None:
        stats.update({"evenements_lus": len(resultats) + ignores, "evenements_ignores": ignores})
    return resultats
