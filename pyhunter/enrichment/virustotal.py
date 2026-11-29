"""
Client minimal de l'API VirusTotal v3 (https://docs.virustotal.com/reference/overview).

On utilise seulement la bibliothèque standard (urllib) : aucune dépendance à
installer. La clé API est lue dans la variable d'environnement VT_API_KEY ou
dans le fichier .env à la racine du projet (exclu de Git).
"""

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

URL_API = "https://www.virustotal.com/api/v3"
CHEMINS = {"ip": "ip_addresses", "domaine": "domains"}


def lire_cle_api(fichier_env=".env"):
    """Clé API : variable d'environnement VT_API_KEY, sinon ligne VT_API_KEY=... du fichier .env."""
    cle = os.environ.get("VT_API_KEY")
    if cle:
        return cle.strip()
    env = Path(fichier_env)
    if env.exists():
        for ligne in env.read_text(encoding="utf-8").splitlines():
            if ligne.strip().startswith("VT_API_KEY="):
                return ligne.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


class ErreurVirusTotal(Exception):
    """Erreur lors de l'appel à l'API (clé invalide, quota dépassé, réseau...)."""


class ClientVirusTotal:
    def __init__(self, cle_api, intervalle_s=15.0, delai_max_s=20):
        self.cle_api = cle_api
        self.intervalle_s = intervalle_s      # API gratuite : 4 requêtes par minute
        self.delai_max_s = delai_max_s
        self._dernier_appel = 0.0

    def interroger(self, type_ioc, valeur):
        """Renvoie un résumé de la réponse VirusTotal, ou statut 'inconnu' si l'IOC est absent."""
        attente = self.intervalle_s - (time.monotonic() - self._dernier_appel)
        if self._dernier_appel and attente > 0:
            time.sleep(attente)                       # respecter le quota de l'API
        self._dernier_appel = time.monotonic()

        requete = urllib.request.Request(f"{URL_API}/{CHEMINS[type_ioc]}/{valeur}",
                                         headers={"x-apikey": self.cle_api, "accept": "application/json"})
        try:
            with urllib.request.urlopen(requete, timeout=self.delai_max_s) as reponse:
                donnees = json.load(reponse)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"source": "virustotal", "trouve": False}
            raisons = {401: "clé API invalide", 429: "quota de requêtes dépassé"}
            raise ErreurVirusTotal(raisons.get(e.code, f"erreur HTTP {e.code}")) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ErreurVirusTotal(f"API injoignable ({e})") from e
        return resumer(donnees)


def resumer(donnees):
    """Garde l'essentiel d'une réponse VirusTotal : statistiques des moteurs et contexte."""
    attributs = donnees.get("data", {}).get("attributes", {})
    stats = attributs.get("last_analysis_stats", {})
    return {
        "source": "virustotal",
        "trouve": True,
        "malveillant": stats.get("malicious", 0),
        "suspect": stats.get("suspicious", 0),
        "sain": stats.get("harmless", 0),
        "non_detecte": stats.get("undetected", 0),
        "reputation": attributs.get("reputation"),
        "pays": attributs.get("country"),
        "proprietaire": attributs.get("as_owner") or attributs.get("registrar"),
    }
