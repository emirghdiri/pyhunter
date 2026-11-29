"""
Référentiel MITRE ATT&CK (extrait) : techniques utilisées par les règles de PyHunter.
https://attack.mitre.org/
"""

TECHNIQUES = {
    "T1046": ("Network Service Discovery", "Découverte"),
    "T1110": ("Brute Force", "Accès aux identifiants"),
    "T1078": ("Valid Accounts", "Accès initial"),
    "T1071.004": ("Application Layer Protocol: DNS", "Commande et contrôle"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Mouvement latéral"),
}


def url_technique(identifiant):
    """Lien vers la page de la technique, ex. T1071.004 -> .../techniques/T1071/004/"""
    return "https://attack.mitre.org/techniques/" + identifiant.replace(".", "/") + "/"


def decrire(identifiant):
    """Renvoie {id, nom, tactique, url} pour une technique (nom inconnu si absente de la liste)."""
    nom, tactique = TECHNIQUES.get(identifiant, ("Technique inconnue", "?"))
    return {"id": identifiant, "nom": nom, "tactique": tactique, "url": url_technique(identifiant)}
