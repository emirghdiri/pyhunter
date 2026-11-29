"""
Étape 4 du pipeline : enrichissement des indicateurs de compromission (IOC).

Pour chaque IOC des alertes (adresse IP ou domaine) :
  1. ignorer les adresses privées et les domaines réservés : aucun service de
     renseignement ne les connaît (statut « non_applicable ») ;
  2. chercher la réponse dans le CACHE local (statut « cache ») ;
  3. sinon, si le mode HORS LIGNE est activé ou qu'il n'y a pas de clé API,
     ne rien interroger (statut « non_verifie ») ;
  4. sinon, interroger VIRUSTOTAL et enregistrer la réponse dans le cache
     (statut « verifie ») ; en cas d'erreur (quota, réseau), l'analyse
     continue (statut « erreur »).
Enfin, un VERDICT est calculé : malveillant, suspect, sain ou inconnu.
"""

import ipaddress

from .cache import Cache
from .virustotal import ClientVirusTotal, ErreurVirusTotal, lire_cle_api

# Domaines de premier niveau réservés (RFC 2606, RFC 6761) : jamais publics
TLD_RESERVES = {"test", "example", "invalid", "localhost", "local"}
DOMAINES_RESERVES = {"example.com", "example.net", "example.org"}
SEUIL_MALVEILLANT = 3        # au moins 3 moteurs le jugent malveillant -> malveillant
SEUIL_SUSPECT = 2            # au moins 2 détections (malveillant + suspect) -> suspect
# Une seule détection est traitée comme un faux positif probable : par exemple,
# 1 moteur sur 92 juge malveillant le serveur DNS de Google (8.8.8.8).


def raison_non_applicable(type_ioc, valeur):
    """Explique pourquoi un IOC ne peut pas être vérifié en ligne, ou renvoie None."""
    if type_ioc == "ip":
        try:
            ip = ipaddress.ip_address(valeur)
        except ValueError:
            return "adresse IP invalide"
        if not ip.is_global:
            return "adresse privée ou réservée (non routable sur Internet)"
    if type_ioc == "domaine":
        valeur = valeur.lower().rstrip(".")
        if valeur.rsplit(".", 1)[-1] in TLD_RESERVES or valeur in DOMAINES_RESERVES:
            return "domaine réservé (RFC 2606), inexistant sur Internet"
    return None


def verdict(reponse):
    """Traduit la réponse VirusTotal en verdict simple."""
    if not reponse or not reponse.get("trouve"):
        return "inconnu"
    if reponse["malveillant"] >= SEUIL_MALVEILLANT:
        return "malveillant"
    if reponse["malveillant"] + reponse["suspect"] >= SEUIL_SUSPECT:
        return "suspect"
    return "sain"


def verifier_ioc(type_ioc, valeur, client, cache, hors_ligne):
    """Enrichit un seul IOC et renvoie le résultat sous forme de dictionnaire."""
    resultat = {"type": type_ioc, "valeur": valeur, "statut": None,
                "verdict": None, "reponse": None, "raison": ""}

    raison = raison_non_applicable(type_ioc, valeur)
    if raison:
        return dict(resultat, statut="non_applicable", raison=raison)

    en_cache = cache.lire(type_ioc, valeur)
    if en_cache is not None:
        return dict(resultat, statut="cache", reponse=en_cache, verdict=verdict(en_cache),
                    raison="réponse lue dans le cache local")

    if hors_ligne or client is None:
        return dict(resultat, statut="non_verifie",
                    raison="mode hors ligne" if hors_ligne else "aucune clé API VirusTotal")

    try:
        reponse = client.interroger(type_ioc, valeur)
    except ErreurVirusTotal as e:
        return dict(resultat, statut="erreur", raison=str(e))
    cache.ecrire(type_ioc, valeur, reponse)
    return dict(resultat, statut="verifie", reponse=reponse, verdict=verdict(reponse),
                raison="réponse obtenue de l'API VirusTotal")


def preparer(hors_ligne=False, client=None, cache=None, dossier_cache="cache"):
    """Crée le cache et, si possible, le client VirusTotal."""
    cache = cache or Cache(dossier_cache)
    if client is None and not hors_ligne:
        cle = lire_cle_api()
        client = ClientVirusTotal(cle) if cle else None
    return client, cache


def enrichir(alertes, hors_ligne=False, client=None, cache=None, dossier_cache="cache"):
    """
    Enrichit les IOC de toutes les alertes (chaque IOC n'est vérifié qu'une fois)
    et ajoute les résultats dans le champ `enrichissement` de chaque alerte.
    Renvoie le dictionnaire {(type, valeur): résultat}.
    """
    client, cache = preparer(hors_ligne, client, cache, dossier_cache)
    resultats = {}
    for alerte in alertes:
        alerte.enrichissement = []
        for ioc in alerte.iocs:
            cle = (ioc["type"], ioc["valeur"])
            if cle not in resultats:
                resultats[cle] = verifier_ioc(ioc["type"], ioc["valeur"], client, cache, hors_ligne)
            alerte.enrichissement.append(resultats[cle])
    return resultats
