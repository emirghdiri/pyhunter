"""
Cache local des réponses de renseignement sur les menaces (dossier cache/).

Chaque indicateur (IOC) vérifié est enregistré dans un petit fichier JSON :
    cache/ip_8.8.8.8.json
    cache/domaine_google.com.json
Avantages : on n'interroge pas deux fois l'API pour le même IOC (l'API
gratuite de VirusTotal est limitée à 4 requêtes par minute), et l'outil
peut fonctionner hors ligne avec les réponses déjà connues.
"""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path


class Cache:
    def __init__(self, dossier="cache", duree_validite_jours=7):
        self.dossier = Path(dossier)
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.validite = timedelta(days=duree_validite_jours)

    def _fichier(self, type_ioc, valeur):
        nom = re.sub(r"[^A-Za-z0-9._-]", "_", f"{type_ioc}_{valeur}")   # nom de fichier sûr
        return self.dossier / f"{nom}.json"

    def lire(self, type_ioc, valeur):
        """Renvoie la réponse en cache, ou None si absente ou trop ancienne."""
        fichier = self._fichier(type_ioc, valeur)
        if not fichier.exists():
            return None
        entree = json.loads(fichier.read_text(encoding="utf-8"))
        date = datetime.fromisoformat(entree["date"])
        if datetime.now(timezone.utc) - date > self.validite:
            return None                                   # trop ancienne : à revérifier
        return entree["reponse"]

    def ecrire(self, type_ioc, valeur, reponse):
        """Enregistre une réponse avec sa date."""
        entree = {"type": type_ioc, "valeur": valeur,
                  "date": datetime.now(timezone.utc).isoformat(), "reponse": reponse}
        self._fichier(type_ioc, valeur).write_text(
            json.dumps(entree, indent=2, ensure_ascii=False), encoding="utf-8")
