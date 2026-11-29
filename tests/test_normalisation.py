"""Tests de l'étape 2 : normalisation vers le schéma commun Event."""

import json
import subprocess
import sys
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pyhunter.models import ACTIONS, CATEGORIES, Event
from pyhunter.normalisation import (charger_evenements, normaliser,
                                    normaliser_ligne_auth, normaliser_paquet)

DATA = Path(__file__).resolve().parent.parent / "data"
ATTAQUANT = "10.0.0.66"
T = datetime(2026, 11, 20, 9, 7, 1, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def evenements():
    if not (DATA / "attack.pcap").exists():
        subprocess.run([sys.executable, str(DATA / "generate_data.py")], check=True)
    return charger_evenements(DATA / "attack.pcap", DATA / "auth.log", annee=2026)


# -------------------------- sur les vraies données --------------------------

def test_tous_les_enregistrements_sont_normalises(evenements):
    assert len(evenements) == 2303 + 39


def test_meme_schema_pour_toutes_les_sources(evenements):
    attendus = {f.name for f in fields(Event)}
    for e in evenements:
        assert isinstance(e, Event)
        assert set(e.vers_dict()) == attendus


def test_valeurs_autorisees(evenements):
    for e in evenements:
        assert e.categorie in CATEGORIES
        assert e.action in ACTIONS


def test_chronologie_triee_et_en_utc(evenements):
    heures = [e.horodatage for e in evenements]
    assert heures == sorted(heures)
    assert all(h.utcoffset().total_seconds() == 0 for h in heures)


def test_correlation_des_deux_sources(evenements):
    """Le brute force de l'attaquant est visible dans le PCAP ET dans l'auth.log."""
    de_lattaquant = [e for e in evenements if e.ip_src == ATTAQUANT and e.port_dst == 22]
    assert {e.source for e in de_lattaquant} == {"pcap", "auth.log"}
    echecs = [e for e in de_lattaquant if e.action == "echec"]
    assert len(echecs) == 30


def test_reference_vers_la_donnee_brute(evenements):
    assert all(e.reference.startswith(("pcap#", "auth.log#")) for e in evenements)


# ------------------------------ cas unitaires ------------------------------

def brut_paquet(**valeurs):
    base = {"source": "pcap", "numero": 1, "horodatage": T, "ip_src": "10.0.0.66",
            "ip_dst": "10.0.0.10", "protocole": "TCP", "port_src": 4444, "port_dst": 80,
            "flags_tcp": "S", "requete_dns": None, "taille": 54}
    base.update(valeurs)
    return base


@pytest.mark.parametrize("flags, action", [
    ("S", "tentative_connexion"),
    ("SA", "connexion_acceptee"),
    ("RA", "connexion_refusee"),
    ("A", "trafic"),
])
def test_traduction_des_flags_tcp(flags, action):
    assert normaliser_paquet(brut_paquet(flags_tcp=flags)).action == action


def test_requete_dns():
    e = normaliser_paquet(brut_paquet(protocole="UDP", flags_tcp=None, port_dst=53,
                                      requete_dns="ABC123.Lab-C2.test"))
    assert e.categorie == "dns" and e.action == "requete_dns"
    assert e.domaine == "abc123.lab-c2.test"      # mis en minuscules


def test_ip_invalide_remplacee_par_none():
    assert normaliser_paquet(brut_paquet(ip_src="999.1.1.1")).ip_src is None


def test_date_sans_fuseau_consideree_utc():
    e = normaliser_paquet(brut_paquet(horodatage=datetime(2026, 11, 20, 9, 7, 1)))
    assert e.horodatage == T


def test_ligne_auth_echec():
    brut = {"source": "auth.log", "numero": 12, "horodatage": T, "machine": "srv-web01",
            "programme": "sshd", "pid": 2101, "action": "echec", "utilisateur": "admin",
            "utilisateur_invalide": False, "ip_src": "10.0.0.66", "port_src": 51002,
            "methode": "password", "message": "Failed password ..."}
    e = normaliser_ligne_auth(brut)
    assert (e.categorie, e.action, e.utilisateur, e.ip_src) == ("authentification", "echec", "admin", ATTAQUANT)
    assert e.protocole == "SSH" and e.port_dst == 22 and e.hote == "srv-web01"
    assert e.reference == "auth.log#12"


def test_source_inconnue_refusee():
    with pytest.raises(ValueError):
        normaliser([{"source": "inconnu", "horodatage": T}])


def test_export_json():
    e = normaliser_paquet(brut_paquet())
    texte = json.dumps(e.vers_dict())
    assert '"horodatage": "2026-11-20T09:07:01+00:00"' in texte
