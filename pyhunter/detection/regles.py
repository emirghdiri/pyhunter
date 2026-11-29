"""
Chargement et validation des règles de détection YAML (dossier rules/).

Une règle décrit :
  - quels événements regarder        -> filtre
  - comment les regrouper            -> grouper_par (ex. par IP source)
  - quoi mesurer dans chaque groupe  -> mesure ("nombre" ou "distincts <champ>")
  - à partir de quand alerter        -> seuil, dans une fenetre de temps
  - comment qualifier l'alerte       -> severite, attack (MITRE ATT&CK)
  - optionnellement, une escalade    -> aggravation si un autre événement suit
"""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

SEVERITES = ("basse", "moyenne", "haute", "critique")
CHAMPS_AUTORISES = {"id", "titre", "description", "filtre", "grouper_par", "mesure",
                    "seuil", "fenetre", "severite", "attack", "escalade", "active"}
CHAMPS_OBLIGATOIRES = {"id", "titre", "filtre", "grouper_par", "mesure", "seuil",
                       "fenetre", "severite", "attack"}
RE_ATTACK = re.compile(r"^T\d{4}(\.\d{3})?$")
RE_DUREE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(s|sec|min|m|h)?\s*$")
UNITES = {None: 1, "s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600}


class RegleInvalide(ValueError):
    """Erreur levée quand une règle YAML est mal écrite."""


def duree_en_secondes(valeur):
    """'60s' -> 60, '10min' -> 600, '1h' -> 3600, 30 -> 30."""
    if isinstance(valeur, (int, float)):
        return float(valeur)
    m = RE_DUREE.match(str(valeur))
    if not m:
        raise RegleInvalide(f"durée invalide : {valeur!r} (exemples : 60s, 10min, 1h)")
    return float(m.group(1)) * UNITES[m.group(2)]


@dataclass
class Regle:
    id: str
    titre: str
    filtre: dict
    grouper_par: str
    mesure: str                 # "nombre" ou "distincts"
    champ_mesure: str | None    # champ compté si mesure = "distincts"
    seuil: int
    fenetre_s: float
    severite: str
    attack: list
    description: str = ""
    escalade: dict | None = None
    fichier: str = ""

    def condition_lisible(self):
        quoi = "événements" if self.mesure == "nombre" else f"{self.champ_mesure} distincts"
        return f"{quoi} >= {self.seuil} en {self.fenetre_s:g} s, par {self.grouper_par}"


def _valider(brute, fichier):
    if not isinstance(brute, dict):
        raise RegleInvalide(f"{fichier} : chaque règle doit être un dictionnaire YAML")
    ident = brute.get("id", "?")
    prefixe = f"{fichier} [{ident}]"
    inconnus = set(brute) - CHAMPS_AUTORISES
    if inconnus:
        raise RegleInvalide(f"{prefixe} : champ(s) inconnu(s) {sorted(inconnus)}")
    manquants = CHAMPS_OBLIGATOIRES - set(brute)
    if manquants:
        raise RegleInvalide(f"{prefixe} : champ(s) obligatoire(s) manquant(s) {sorted(manquants)}")
    if brute["severite"] not in SEVERITES:
        raise RegleInvalide(f"{prefixe} : sévérité {brute['severite']!r} invalide, choisir parmi {SEVERITES}")
    if not isinstance(brute["filtre"], dict):
        raise RegleInvalide(f"{prefixe} : 'filtre' doit être un dictionnaire")

    mesure = str(brute["mesure"]).split()
    if mesure == ["nombre"]:
        type_mesure, champ = "nombre", None
    elif len(mesure) == 2 and mesure[0] == "distincts":
        type_mesure, champ = "distincts", mesure[1]
    else:
        raise RegleInvalide(f"{prefixe} : mesure invalide {brute['mesure']!r} (« nombre » ou « distincts <champ> »)")

    if not isinstance(brute["seuil"], int) or brute["seuil"] < 1:
        raise RegleInvalide(f"{prefixe} : le seuil doit être un entier positif")

    attack = brute["attack"] if isinstance(brute["attack"], list) else [brute["attack"]]
    for t in attack:
        if not RE_ATTACK.match(str(t)):
            raise RegleInvalide(f"{prefixe} : identifiant ATT&CK invalide {t!r} (ex. T1110 ou T1071.004)")

    escalade = brute.get("escalade")
    if escalade is not None:
        for cle in ("si_suivi_de", "dans", "severite"):
            if cle not in escalade:
                raise RegleInvalide(f"{prefixe} : escalade incomplète, '{cle}' manquant")
        if escalade["severite"] not in SEVERITES:
            raise RegleInvalide(f"{prefixe} : sévérité d'escalade invalide")
        escalade = dict(escalade, dans_s=duree_en_secondes(escalade["dans"]),
                        attack=[str(t) for t in escalade.get("attack", [])])

    return Regle(
        id=str(brute["id"]), titre=str(brute["titre"]), filtre=brute["filtre"],
        grouper_par=str(brute["grouper_par"]), mesure=type_mesure, champ_mesure=champ,
        seuil=brute["seuil"], fenetre_s=duree_en_secondes(brute["fenetre"]),
        severite=brute["severite"], attack=[str(t) for t in attack],
        description=" ".join(str(brute.get("description", "")).split()),
        escalade=escalade, fichier=str(fichier),
    )


def charger_regles(chemin):
    """Charge un fichier YAML ou tous les fichiers .yaml/.yml d'un dossier."""
    chemin = Path(chemin)
    if chemin.is_dir():
        fichiers = sorted(list(chemin.glob("*.yaml")) + list(chemin.glob("*.yml")))
    elif chemin.exists():
        fichiers = [chemin]
    else:
        raise FileNotFoundError(f"Règles introuvables : {chemin}")

    regles, vus = [], set()
    for fichier in fichiers:
        contenu = yaml.safe_load(fichier.read_text(encoding="utf-8")) or []
        if isinstance(contenu, dict):
            contenu = [contenu]
        for brute in contenu:
            if isinstance(brute, dict) and brute.get("active", True) is False:
                continue                                  # règle désactivée
            regle = _valider(brute, fichier.name)
            if regle.id in vus:
                raise RegleInvalide(f"{fichier.name} : identifiant de règle en double {regle.id}")
            vus.add(regle.id)
            regles.append(regle)
    return regles
