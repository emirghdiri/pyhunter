"""Tests de l'étape 1 : ingestion du PCAP et de l'auth.log."""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pyhunter.ingestion import analyser_ligne, lire_authlog, lire_pcap

DATA = Path(__file__).resolve().parent.parent / "data"
ATTAQUANT, VICTIME = "10.0.0.66", "10.0.0.10"


@pytest.fixture(scope="session", autouse=True)
def donnees():
    """Génère les données synthétiques si elles n'existent pas encore."""
    if not (DATA / "attack.pcap").exists() or not (DATA / "auth.log").exists():
        subprocess.run([sys.executable, str(DATA / "generate_data.py")], check=True)


@pytest.fixture(scope="session")
def paquets():
    return lire_pcap(DATA / "attack.pcap")


@pytest.fixture(scope="session")
def lignes():
    return lire_authlog(DATA / "auth.log", annee=2026)


@pytest.fixture(scope="session")
def verite():
    return json.loads((DATA / "ground_truth.json").read_text(encoding="utf-8"))


# ------------------------------ PCAP ------------------------------

def test_pcap_tous_les_paquets_sont_lus(paquets):
    assert len(paquets) == 2303


def test_pcap_champs_extraits(paquets):
    p = paquets[0]
    for champ in ("horodatage", "ip_src", "ip_dst", "protocole", "port_src", "port_dst"):
        assert champ in p
    assert p["horodatage"].tzinfo is not None


def test_pcap_scan_visible(paquets, verite):
    """Les 1024 SYN du scan sont bien lus (vers des ports tous différents)."""
    scan = [p for p in paquets if p["ip_src"] == ATTAQUANT and p["flags_tcp"] == "S"
            and p["port_dst"] != 22]
    ports = {p["port_dst"] for p in scan}
    assert len(ports) >= verite["attaques"][0]["ports_testes"] - 1   # 1024 ports, dont le 22


def test_pcap_requetes_dns_c2(paquets, verite):
    dns_c2 = [p["requete_dns"] for p in paquets
              if p["requete_dns"] and p["requete_dns"].endswith("lab-c2.test")]
    assert len(dns_c2) == verite["attaques"][2]["requetes"]
    assert dns_c2[0] == verite["attaques"][2]["exemples"][0]


def test_pcap_fichier_absent():
    with pytest.raises(FileNotFoundError):
        lire_pcap(DATA / "inexistant.pcap")


# ---------------------------- auth.log ----------------------------

def test_authlog_toutes_les_lignes_sont_lues(lignes):
    assert len(lignes) == 39


def test_authlog_echecs_de_l_attaquant(lignes, verite):
    echecs = [l for l in lignes if l["action"] == "echec" and l["ip_src"] == ATTAQUANT]
    assert len(echecs) == verite["attaques"][1]["echecs"]


def test_authlog_succes_apres_brute_force(lignes):
    succes = [l for l in lignes if l["action"] == "succes" and l["ip_src"] == ATTAQUANT]
    assert len(succes) == 1
    assert succes[0]["utilisateur"] == "admin"


def test_analyse_ligne_echec():
    ligne = "Nov 20 09:07:01 srv-web01 sshd[2101]: Failed password for admin from 10.0.0.66 port 51002 ssh2"
    e = analyser_ligne(ligne, annee=2026)
    assert e["action"] == "echec"
    assert e["utilisateur"] == "admin"
    assert e["ip_src"] == "10.0.0.66"
    assert e["port_src"] == 51002
    assert e["horodatage"] == datetime(2026, 11, 20, 9, 7, 1, tzinfo=timezone.utc)


def test_analyse_ligne_utilisateur_invalide():
    ligne = "Nov 20 09:07:04 srv-web01 sshd[2103]: Failed password for invalid user test from 10.0.0.66 port 51006 ssh2"
    e = analyser_ligne(ligne, annee=2026)
    assert e["action"] == "echec"
    assert e["utilisateur"] == "test"
    assert e["utilisateur_invalide"] is True


def test_analyse_ligne_non_ssh():
    ligne = "Nov 20 09:00:00 srv-web01 CRON[1500]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"
    assert analyser_ligne(ligne, annee=2026)["action"] == "autre"


def test_ligne_mal_formee_ignoree(tmp_path):
    fichier = tmp_path / "auth.log"
    fichier.write_text("ligne corrompue sans format syslog\n"
                       "Nov 20 09:02:00 srv-web01 sshd[1]: Accepted password for ahmed from 10.0.0.20 port 52000 ssh2\n",
                       encoding="utf-8")
    stats = {}
    resultat = lire_authlog(fichier, annee=2026, stats=stats)
    assert len(resultat) == 1
    assert stats["lignes_ignorees"] == 1
