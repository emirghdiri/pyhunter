"""Tests de la source Windows : écriture/lecture .evtx, normalisation et règle BF-002 (brute force RDP)."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pyhunter.cli import main
from pyhunter.detection import charger_regles, detecter
from pyhunter.ingestion import analyser_evenement, lire_evtx
from pyhunter.models import Event
from pyhunter.normalisation import charger_evenements, normaliser_evtx

RACINE = Path(__file__).resolve().parent.parent
DATA, REGLES = RACINE / "data", RACINE / "rules"
EVTX = DATA / "security.evtx"
T0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)

XML_4625 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4625</EventID><TimeCreated SystemTime="2026-11-20T09:20:04.1234567Z"/>
    <EventRecordID>42</EventRecordID><Channel>Security</Channel><Computer>WIN-SRV01.lab.test</Computer></System>
  <EventData><Data Name="TargetUserName">admin</Data><Data Name="LogonType">10</Data>
    <Data Name="IpAddress">10.0.0.66</Data><Data Name="IpPort">40014</Data>
    <Data Name="SubStatus">0xc000006a</Data></EventData></Event>"""


@pytest.fixture(scope="module")
def bruts():
    if not EVTX.exists():
        subprocess.run([sys.executable, str(DATA / "generate_data.py")], check=True)
    return lire_evtx(EVTX)


@pytest.fixture(scope="module")
def verite():
    return {a["id"]: a for a in json.loads((DATA / "ground_truth.json").read_text(encoding="utf-8"))["attaques"]}


# ------------------------------- ingestion --------------------------------

def test_fichier_evtx_valide(bruts):
    """Le fichier généré respecte le format Windows : signatures et sommes de contrôle CRC32."""
    from Evtx.Evtx import Evtx
    with Evtx(str(EVTX)) as journal:
        entete = journal.get_file_header()
        assert entete.verify()
        assert all(chunk.verify() for chunk in entete.chunks())


def test_lecture_evtx(bruts, verite):
    assert len(bruts) == 35
    echecs = [b for b in bruts if b["action"] == "echec" and b["ip_src"] == verite["BF-002"]["ip_source"]]
    assert len(echecs) == verite["BF-002"]["echecs"]
    assert all(b["id_evenement"] == 4625 and b["type_ouverture"] == 10 for b in echecs)
    assert bruts == sorted(bruts, key=lambda b: b["horodatage"])


def test_analyser_evenement_xml():
    """Même XML que celui exporté par Windows (Get-WinEvent ... ToXml())."""
    b = analyser_evenement(XML_4625)
    assert b["id_evenement"] == 4625 and b["action"] == "echec" and b["numero"] == 42
    assert b["horodatage"] == datetime(2026, 11, 20, 9, 20, 4, 123456, tzinfo=timezone.utc)
    assert (b["utilisateur"], b["ip_src"], b["port_src"], b["moyen"]) == ("admin", "10.0.0.66", 40014, "rdp")


def test_ouverture_locale_sans_ip(bruts):
    """Les sessions de service (LogonType 5) n'ont pas d'adresse IP : '-' devient None."""
    service = [b for b in bruts if b["type_ouverture"] == 5]
    assert service and all(b["ip_src"] is None and b["utilisateur"] == "SYSTEM" for b in service)


# ------------------------------ normalisation ------------------------------

def test_normalisation_rdp():
    e = normaliser_evtx(analyser_evenement(XML_4625))
    assert (e.source, e.categorie, e.action) == ("evtx", "authentification", "echec")
    assert (e.protocole, e.port_dst, e.hote, e.reference) == ("RDP", 3389, "WIN-SRV01.lab.test", "evtx#42")


def test_chronologie_trois_sources():
    evts = charger_evenements(DATA / "attack.pcap", DATA / "auth.log", 2026, EVTX)
    assert {e.source for e in evts} == {"pcap", "auth.log", "evtx"}
    assert len(evts) == 2303 + 39 + 35
    assert evts == sorted(evts, key=lambda e: e.horodatage)


# -------------------------------- détection --------------------------------

def test_bf002_detecte(verite):
    alertes = detecter(charger_evenements(evtx=EVTX), REGLES)
    assert [a.regle_id for a in alertes] == ["BF-002"]         # l'admin (1 seul échec) ne déclenche rien
    a = alertes[0]
    assert a.groupe == {"ip_src": verite["BF-002"]["ip_source"]}
    assert a.severite == "haute" and a.attack == ["T1110"] and a.escalade is None   # aucun succès
    assert a.nombre_evenements == 25 and all(r.startswith("evtx#") for r in a.references)


def test_bf001_ignore_les_echecs_windows():
    """La règle SSH ne compte pas les échecs RDP (et inversement)."""
    evts = charger_evenements(DATA / "attack.pcap", DATA / "auth.log", 2026, EVTX)
    alertes = {a.regle_id: a for a in detecter(evts, REGLES)}
    assert all(r.startswith("auth.log#") for r in alertes["BF-001"].references)
    assert all(r.startswith("evtx#") for r in alertes["BF-002"].references)


def test_escalade_rdp():
    """12 échecs RDP puis un succès RDP de la même IP -> critique, T1078 et T1021.001."""
    evts = [Event(horodatage=T0 + timedelta(seconds=2 * i), source="evtx", categorie="authentification",
                  action="echec", ip_src="10.0.0.99", protocole="RDP", reference=f"evtx#{i}")
            for i in range(12)]
    evts.append(Event(horodatage=T0 + timedelta(seconds=60), source="evtx", categorie="authentification",
                      action="succes", ip_src="10.0.0.99", protocole="RDP", utilisateur="admin",
                      reference="evtx#99"))
    [a] = detecter(evts, charger_regles(REGLES / "bruteforce_rdp.yaml"))
    assert a.severite == "critique" and a.attack == ["T1110", "T1078", "T1021.001"]
    assert "evtx#99" in a.escalade


# ------------------------------ commande finale -----------------------------

def test_commande_finale_avec_evtx(tmp_path):
    code = main(["--pcap", str(DATA / "attack.pcap"), "--authlog", str(DATA / "auth.log"),
                 "--evtx", str(EVTX), "--annee", "2026", "--hors-ligne",
                 "--cache", str(tmp_path / "cache"), "--sortie", str(tmp_path)])
    assert code == 0
    rapport = json.loads((tmp_path / "rapport.json").read_text(encoding="utf-8"))
    assert rapport["resume"]["alertes"] == 4
    assert "security.evtx" in rapport["sources"]["fichiers"]
    assert "Brute force RDP" in (tmp_path / "rapport.html").read_text(encoding="utf-8")


def test_champs_dans_l_ordre_officiel():
    """L'Observateur d'événements remplit son message par position : l'ordre des champs doit être celui de Microsoft."""
    import xml.etree.ElementTree as ET
    from Evtx.Evtx import Evtx
    sys.path.insert(0, str(DATA))
    from evtx_writer import EVENEMENTS
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    vus = set()
    with Evtx(str(EVTX)) as journal:
        for enr in journal.records():
            racine = ET.fromstring(enr.xml())
            id_evt = int(racine.findtext("e:System/e:EventID", namespaces=ns))
            noms = [d.get("Name") for d in racine.findall("e:EventData/e:Data", ns)]
            assert noms == EVENEMENTS[id_evt]["champs"]
            assert int(racine.findtext("e:System/e:Version", namespaces=ns)) == EVENEMENTS[id_evt]["version"]
            vus.add(id_evt)
    assert vus == {4624, 4625, 4634}
    assert len(EVENEMENTS[4625]["champs"]) == 21 and len(EVENEMENTS[4624]["champs"]) == 27


def test_lecteur_strict_libevtx(tmp_path):
    """Lecteur strict (libevtx, proche de Windows) : toutes les tailles d'enregistrement doivent passer.
    Test ignoré si libevtx-python n'est pas installé."""
    pyevtx = pytest.importorskip("pyevtx")
    sys.path.insert(0, str(DATA))
    from evtx_writer import EcrivainEvtx
    w = EcrivainEvtx()
    for i in range(400):                                   # longueurs de noms variées -> tous les bourrages
        w.ajouter([4624, 4625, 4634][i % 3], T0 + timedelta(seconds=i), "WIN-SRV01.lab.test",
                  {"TargetUserName": "u" * (1 + i % 17), "IpAddress": "10.0.0.66"})
    w.enregistrer(tmp_path / "stress.evtx")
    for chemin in (EVTX, tmp_path / "stress.evtx"):
        f = pyevtx.file()
        f.open(str(chemin))
        for i in range(f.number_of_records):
            f.get_record(i).get_xml_string()               # lève une exception si l'enregistrement est invalide
        f.close()
