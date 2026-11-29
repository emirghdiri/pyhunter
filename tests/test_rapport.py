"""Tests de l'étape 5 (rapports JSON et HTML) et de la commande finale (pipeline complet)."""

import json
from pathlib import Path

import pytest

from pyhunter.cli import main
from pyhunter.detection import charger_regles, detecter
from pyhunter.enrichment import Cache, enrichir
from pyhunter.normalisation import charger_evenements
from pyhunter.reporting import construire, ecrire_json, generer_html

RACINE = Path(__file__).resolve().parent.parent
PCAP, AUTHLOG, REGLES = RACINE / "data" / "attack.pcap", RACINE / "data" / "auth.log", RACINE / "rules"


@pytest.fixture(scope="module")
def contenu(tmp_path_factory):
    evenements = charger_evenements(PCAP, AUTHLOG, annee=2026)
    regles = charger_regles(REGLES)
    alertes = detecter(evenements, regles)
    resultats = enrichir(alertes, hors_ligne=True, cache=Cache(tmp_path_factory.mktemp("cache")))
    return construire(alertes, evenements, regles, resultats, ["attack.pcap", "auth.log"], hors_ligne=True)


def test_resume(contenu):
    assert contenu["resume"]["alertes"] == 3
    assert contenu["resume"]["severite_max"] == "critique"
    assert contenu["resume"]["par_severite"] == {"critique": 1, "haute": 1, "moyenne": 1, "basse": 0}
    assert contenu["sources"]["evenements"] == 2342


def test_correspondance_mitre(contenu):
    ids = {t["id"]: t for t in contenu["mitre_attack"]}
    assert set(ids) == {"T1046", "T1110", "T1078", "T1071.004"}
    assert ids["T1071.004"]["url"] == "https://attack.mitre.org/techniques/T1071/004/"
    assert ids["T1110"]["tactique"] == "Accès aux identifiants"


def test_chronologie_triee_avec_escalade(contenu):
    heures = [l["horodatage"] for l in contenu["chronologie"]]
    assert heures == sorted(heures)
    assert any(l["texte"].startswith("Escalade") and l["horodatage"].strftime("%H:%M:%S") == "09:08:10"
               for l in contenu["chronologie"])


def test_json_valide(contenu, tmp_path):
    chemin = ecrire_json(contenu, tmp_path / "rapport.json")
    relu = json.loads(chemin.read_text(encoding="utf-8"))
    assert [a["regle_id"] for a in relu["alertes"]] == ["SCAN-001", "BF-001", "DNS-001"]
    assert relu["alertes"][1]["attack_details"][0]["nom"] == "Brute Force"


def test_html_complet(contenu):
    html = generer_html(contenu)
    for attendu in ("SCAN-001", "BF-001", "DNS-001", "T1071.004", "lab-c2.test", "Chronologie", "09:08:10"):
        assert attendu in html
    assert "$" not in html.split("<style>")[0] + html.split("</style>")[1]   # tout est rempli


def test_html_echappe_les_valeurs(contenu):
    """Un nom de domaine piégé ne doit pas pouvoir injecter de code dans la page."""
    piege = dict(contenu, iocs=[{"type": "domaine", "valeur": "<script>alert(1)</script>", "statut": "non_verifie",
                                 "verdict": None, "reponse": None, "raison": "test"}])
    html = generer_html(piege)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_commande_complete(tmp_path, capsys):
    """Le pipeline complet tourne et produit les deux rapports."""
    code = main(["--pcap", str(PCAP), "--authlog", str(AUTHLOG), "--rules", str(REGLES), "--annee", "2026",
                 "--hors-ligne", "--cache", str(tmp_path / "cache"), "--sortie", str(tmp_path / "out")])
    assert code == 0
    assert (tmp_path / "out" / "rapport.html").exists() and (tmp_path / "out" / "rapport.json").exists()
    sortie = capsys.readouterr().out
    assert "[5/5] Rapport" in sortie and "3 alerte(s)" in sortie


def test_commande_sans_fichier():
    with pytest.raises(SystemExit):
        main([])
