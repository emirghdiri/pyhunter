"""Tests de l'étape 3 : détection par règles YAML."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pyhunter.detection import (RegleInvalide, charger_regles, detecter,
                                duree_en_secondes, entropie)
from pyhunter.models import Event
from pyhunter.normalisation import charger_evenements

RACINE = Path(__file__).resolve().parent.parent
DATA, REGLES = RACINE / "data", RACINE / "rules"
T0 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def evenements():
    if not (DATA / "attack.pcap").exists():
        subprocess.run([sys.executable, str(DATA / "generate_data.py")], check=True)
    return charger_evenements(DATA / "attack.pcap", DATA / "auth.log", annee=2026)


@pytest.fixture(scope="module")
def alertes(evenements):
    return detecter(evenements, REGLES)


@pytest.fixture(scope="module")
def verite():
    return {a["id"]: a for a in json.loads((DATA / "ground_truth.json").read_text(encoding="utf-8"))["attaques"]}


def par_id(alertes):
    return {a.regle_id: a for a in alertes}


# ------------------------------ les règles ------------------------------

def test_quatre_regles_chargees():
    regles = charger_regles(REGLES)
    assert {r.id for r in regles} == {"SCAN-001", "BF-001", "BF-002", "DNS-001"}


@pytest.mark.parametrize("texte, secondes", [("60s", 60), ("10min", 600), ("5m", 300), ("1h", 3600), (30, 30)])
def test_durees(texte, secondes):
    assert duree_en_secondes(texte) == secondes


def test_regle_invalide_refusee(tmp_path):
    (tmp_path / "mauvaise.yaml").write_text(
        "- id: X-001\n  titre: Test\n  filtre: {action: echec}\n  grouper_par: ip_src\n"
        "  mesure: nombre\n  seuil: 10\n  fenetre: 60s\n  severite: enorme\n  attack: [T1110]\n",
        encoding="utf-8")
    with pytest.raises(RegleInvalide, match="sévérité"):
        charger_regles(tmp_path)


def test_entropie():
    assert entropie("www") == 0
    assert entropie("security") == pytest.approx(3.0)
    assert entropie("b94874frhocn9j2q") > 3.2


# ------------------------- sur le scénario d'attaque -------------------------

def test_exactement_trois_alertes(alertes):
    assert sorted(a.regle_id for a in alertes) == ["BF-001", "DNS-001", "SCAN-001"]


def test_scan_detecte(alertes, verite):
    a = par_id(alertes)["SCAN-001"]
    assert a.groupe == {"ip_src": verite["SCAN-001"]["ip_source"]}
    assert a.valeur == verite["SCAN-001"]["ports_testes"]
    assert a.attack == ["T1046"]


def test_brute_force_detecte_et_escalade(alertes, verite):
    a = par_id(alertes)["BF-001"]
    assert a.groupe == {"ip_src": verite["BF-001"]["ip_source"]}
    assert a.nombre_evenements == verite["BF-001"]["echecs"]
    assert a.severite == "critique"                    # escalade : connexion réussie ensuite
    assert a.attack == ["T1110", "T1078"]
    assert "admin" in a.escalade


def test_dns_suspect_detecte(alertes, verite):
    a = par_id(alertes)["DNS-001"]
    assert a.groupe == {"domaine_parent": verite["DNS-001"]["domaine_c2"]}
    assert a.nombre_evenements == verite["DNS-001"]["requetes"]
    assert a.iocs == [{"type": "domaine", "valeur": "lab-c2.test"}]


def test_pas_de_faux_positif(alertes):
    """La faute de frappe de l'admin (10.0.0.20) et les domaines légitimes ne déclenchent rien."""
    groupes = [v for a in alertes for v in a.groupe.values()]
    assert "10.0.0.20" not in groupes
    assert not any("ubuntu" in str(v) or "github" in str(v) for v in groupes)


def test_alertes_tracables(alertes, evenements):
    references = {e.reference for e in evenements}
    for a in alertes:
        assert a.references and set(a.references) <= references


# ------------------------- comportement du moteur -------------------------

def echecs(n, ecart_s, ip="10.0.0.99"):
    return [Event(horodatage=T0 + timedelta(seconds=i * ecart_s), source="auth.log",
                  categorie="authentification", action="echec", ip_src=ip, protocole="SSH",
                  utilisateur="root", reference=f"auth.log#{i}") for i in range(n)]


def test_fenetre_glissante():
    regles = charger_regles(REGLES / "bruteforce_ssh.yaml")
    assert len(detecter(echecs(10, 5), regles)) == 1       # 10 échecs en 45 s -> alerte
    assert detecter(echecs(10, 60), regles) == []          # 10 échecs étalés sur 9 min -> rien


def test_seuil_configurable(tmp_path):
    """Changer le seuil dans le YAML suffit à changer le comportement, sans toucher au code."""
    texte = (REGLES / "bruteforce_ssh.yaml").read_text(encoding="utf-8").replace("seuil: 10", "seuil: 40")
    (tmp_path / "bf.yaml").write_text(texte, encoding="utf-8")
    assert detecter(echecs(30, 1), charger_regles(tmp_path)) == []


def test_export_json(alertes):
    texte = json.dumps([a.vers_dict() for a in alertes])
    assert '"regle_id": "BF-001"' in texte
