"""Tests de l'étape 4 : enrichissement des IOC (sans aucun appel réseau)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pyhunter.detection import detecter
from pyhunter.enrichment import (Cache, ErreurVirusTotal, enrichir, lire_cle_api,
                                 raison_non_applicable, verdict, verifier_ioc)
from pyhunter.enrichment.virustotal import resumer
from pyhunter.normalisation import charger_evenements

RACINE = Path(__file__).resolve().parent.parent
REPONSE_SAINE = {"source": "virustotal", "trouve": True, "malveillant": 0, "suspect": 0,
                 "sain": 60, "non_detecte": 30, "reputation": 500, "pays": "US", "proprietaire": "GOOGLE"}


class FauxClient:
    """Remplace l'API VirusTotal pendant les tests : compte les appels, ne touche pas au réseau."""

    def __init__(self, reponse=REPONSE_SAINE, erreur=None):
        self.reponse, self.erreur, self.appels = reponse, erreur, 0

    def interroger(self, type_ioc, valeur):
        self.appels += 1
        if self.erreur:
            raise ErreurVirusTotal(self.erreur)
        return self.reponse


@pytest.fixture
def cache(tmp_path):
    return Cache(tmp_path / "cache")


# --------------------------- IOC non vérifiables ---------------------------

@pytest.mark.parametrize("type_ioc, valeur, applicable", [
    ("ip", "10.0.0.66", False),            # privée (RFC 1918)
    ("ip", "203.0.113.10", False),         # documentation (RFC 5737)
    ("ip", "8.8.8.8", True),
    ("domaine", "lab-c2.test", False),     # TLD réservé (RFC 2606)
    ("domaine", "google.com", True),
])
def test_ioc_non_applicable(type_ioc, valeur, applicable):
    assert (raison_non_applicable(type_ioc, valeur) is None) == applicable


# ------------------------------- verdict -------------------------------

@pytest.mark.parametrize("malveillant, suspect, attendu", [
    (0, 0, "sain"),
    (1, 0, "sain"),            # une seule détection : faux positif probable (cas réel de 8.8.8.8)
    (1, 1, "suspect"),
    (0, 2, "suspect"),
    (3, 0, "malveillant"),
])
def test_verdict(malveillant, suspect, attendu):
    assert verdict(dict(REPONSE_SAINE, malveillant=malveillant, suspect=suspect)) == attendu


def test_verdict_inconnu():
    assert verdict({"source": "virustotal", "trouve": False}) == "inconnu"


# -------------------------------- cache --------------------------------

def test_cache_ecriture_lecture(cache):
    assert cache.lire("ip", "8.8.8.8") is None
    cache.ecrire("ip", "8.8.8.8", REPONSE_SAINE)
    assert cache.lire("ip", "8.8.8.8") == REPONSE_SAINE


def test_cache_expire(cache):
    cache.ecrire("ip", "8.8.8.8", REPONSE_SAINE)
    fichier = next(cache.dossier.glob("*.json"))
    entree = json.loads(fichier.read_text(encoding="utf-8"))
    entree["date"] = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    fichier.write_text(json.dumps(entree), encoding="utf-8")
    assert cache.lire("ip", "8.8.8.8") is None          # trop ancienne : à revérifier


# ------------------------- vérification d'un IOC -------------------------

def test_api_puis_cache(cache):
    """1er appel : API puis mise en cache ; 2e appel : cache, sans nouvel appel à l'API."""
    client = FauxClient()
    premier = verifier_ioc("ip", "8.8.8.8", client, cache, hors_ligne=False)
    second = verifier_ioc("ip", "8.8.8.8", client, cache, hors_ligne=False)
    assert (premier["statut"], second["statut"]) == ("verifie", "cache")
    assert second["verdict"] == "sain"
    assert client.appels == 1


def test_mode_hors_ligne(cache):
    client = FauxClient()
    r = verifier_ioc("ip", "8.8.8.8", client, cache, hors_ligne=True)
    assert r["statut"] == "non_verifie" and client.appels == 0


def test_hors_ligne_utilise_le_cache(cache):
    cache.ecrire("domaine", "google.com", REPONSE_SAINE)
    r = verifier_ioc("domaine", "google.com", None, cache, hors_ligne=True)
    assert r["statut"] == "cache"


def test_erreur_api_n_arrete_pas_l_analyse(cache):
    r = verifier_ioc("ip", "8.8.8.8", FauxClient(erreur="quota de requêtes dépassé"), cache, hors_ligne=False)
    assert r["statut"] == "erreur" and "quota" in r["raison"]
    assert cache.lire("ip", "8.8.8.8") is None          # une erreur n'est jamais mise en cache


def test_resume_reponse_virustotal():
    brute = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1,
             "harmless": 50, "undetected": 30}, "reputation": -20, "country": "RU", "as_owner": "ACME"}}}
    r = resumer(brute)
    assert (r["malveillant"], r["suspect"], r["pays"]) == (5, 1, "RU")
    assert verdict(r) == "malveillant"


def test_cle_api_depuis_fichier_env(tmp_path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    assert lire_cle_api() is None
    (tmp_path / ".env").write_text("VT_API_KEY=abc123\n", encoding="utf-8")
    assert lire_cle_api() == "abc123"


# --------------------------- sur le scénario ---------------------------

def test_enrichissement_des_alertes(cache):
    evenements = charger_evenements(RACINE / "data" / "attack.pcap", RACINE / "data" / "auth.log", annee=2026)
    alertes = detecter(evenements, RACINE / "rules")
    client = FauxClient()
    resultats = enrichir(alertes, client=client, cache=cache)
    assert set(resultats) == {("ip", "10.0.0.66"), ("domaine", "lab-c2.test")}   # chaque IOC une seule fois
    assert all(r["statut"] == "non_applicable" for r in resultats.values())    # privés / réservés
    assert client.appels == 0
    assert all(a.enrichissement for a in alertes)
