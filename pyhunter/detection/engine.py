"""
Étape 3 du pipeline : moteur de détection.

Pour chaque règle YAML :
  1. FILTRER   : garder les événements qui correspondent au filtre ;
  2. GROUPER   : les regrouper (ex. par IP source) ;
  3. MESURER   : dans une fenêtre de temps glissante, compter les événements
                 ou les valeurs distinctes (ex. ports différents) ;
  4. COMPARER  : si la mesure atteint le seuil, créer une alerte ;
  5. ESCALADER : si un événement aggravant suit (ex. connexion réussie après
                 une force brute), augmenter la sévérité.
"""

import math
from collections import Counter, deque

from ..models import ORDRE_SEVERITE, Alerte
from .regles import charger_regles

# Champs dont on résume les valeurs dans les détails d'une alerte
CHAMPS_DETAILS = ("ip_src", "ip_dst", "port_dst", "utilisateur", "domaine", "hote")


# ----------------------------------------------------------------------
# Champs calculés (utilisables dans les filtres et le regroupement)
# ----------------------------------------------------------------------
def entropie(texte):
    """Entropie de Shannon (en bits) : faible pour un mot, élevée pour une chaîne aléatoire."""
    if not texte:
        return 0.0
    n = len(texte)
    return -sum(c / n * math.log2(c / n) for c in Counter(texte).values())


def _etiquettes(domaine):
    return domaine.split(".") if domaine else []


def valeur(evenement, champ):
    """Valeur d'un champ d'un Event, y compris les champs calculés pour le DNS."""
    if champ in ("sous_domaine", "longueur_sous_domaine", "entropie_sous_domaine", "domaine_parent"):
        etiquettes = _etiquettes(evenement.domaine)
        parent = ".".join(etiquettes[-2:]) if len(etiquettes) >= 2 else (evenement.domaine or None)
        sous = etiquettes[0] if len(etiquettes) > 2 else ""
        return {"sous_domaine": sous,
                "longueur_sous_domaine": len(sous),
                "entropie_sous_domaine": entropie(sous),
                "domaine_parent": parent}[champ]
    if hasattr(evenement, champ):
        return getattr(evenement, champ)
    return evenement.details.get(champ)


def correspond(evenement, filtre):
    """Vrai si l'événement respecte toutes les conditions du filtre."""
    for champ, attendu in filtre.items():
        v = valeur(evenement, champ)
        if isinstance(attendu, dict):                       # {min: .., max: ..}
            if v is None:
                return False
            if "min" in attendu and v < attendu["min"]:
                return False
            if "max" in attendu and v > attendu["max"]:
                return False
        elif isinstance(attendu, list):                     # une valeur parmi plusieurs
            if v not in attendu:
                return False
        elif v != attendu:                                  # égalité simple
            return False
    return True


# ----------------------------------------------------------------------
# Fenêtre de temps glissante
# ----------------------------------------------------------------------
def periodes_en_alerte(evenements, regle):
    """
    Parcourt les événements d'un groupe (triés par heure) avec une fenêtre
    glissante de `regle.fenetre_s` secondes. Renvoie les périodes où la mesure
    atteint le seuil, sous forme de (liste d'événements, valeur maximale).
    """
    fenetre = deque()
    compteur = Counter()          # pour la mesure "distincts"
    marques = [False] * len(evenements)
    pic = [0] * len(evenements)

    for j, e in enumerate(evenements):
        fenetre.append(j)
        if regle.mesure == "distincts":
            compteur[valeur(e, regle.champ_mesure)] += 1
        # retirer les événements sortis de la fenêtre
        while (e.horodatage - evenements[fenetre[0]].horodatage).total_seconds() > regle.fenetre_s:
            i = fenetre.popleft()
            if regle.mesure == "distincts":
                cle = valeur(evenements[i], regle.champ_mesure)
                compteur[cle] -= 1
                if compteur[cle] == 0:
                    del compteur[cle]
        mesure = len(fenetre) if regle.mesure == "nombre" else len(compteur)
        if mesure >= regle.seuil:
            for i in fenetre:     # tous les événements de la fenêtre font partie de l'alerte
                marques[i] = True
                pic[i] = max(pic[i], mesure)

    # regrouper les événements marqués consécutifs en périodes distinctes
    periodes, courante, valeur_max = [], [], 0
    for e, marque, p in zip(evenements, marques, pic):
        if marque:
            courante.append(e)
            valeur_max = max(valeur_max, p)
        elif courante:
            periodes.append((courante, valeur_max))
            courante, valeur_max = [], 0
    if courante:
        periodes.append((courante, valeur_max))
    return periodes


# ----------------------------------------------------------------------
# Construction des alertes
# ----------------------------------------------------------------------
def _resume_details(evenements):
    """Pour chaque champ utile : nombre de valeurs différentes et les 5 plus fréquentes."""
    details = {}
    for champ in CHAMPS_DETAILS:
        c = Counter(getattr(e, champ) for e in evenements if getattr(e, champ) is not None)
        if c:
            details[champ] = {"distincts": len(c), "principaux": dict(c.most_common(5))}
    return details


def _iocs(regle, cle_groupe):
    """Indicateurs de compromission de l'alerte : l'IP ou le domaine en cause."""
    if regle.grouper_par in ("ip_src", "ip_dst"):
        return [{"type": "ip", "valeur": cle_groupe}]
    if regle.grouper_par in ("domaine", "domaine_parent"):
        return [{"type": "domaine", "valeur": cle_groupe}]
    return []


def _appliquer_escalade(alerte, regle, cle_groupe, tous):
    """Aggrave l'alerte si l'événement décrit dans 'escalade' suit l'attaque."""
    esc = regle.escalade
    if not esc:
        return
    for e in tous:
        delai = (e.horodatage - alerte.fin).total_seconds()
        if (0 <= delai <= esc["dans_s"] or alerte.debut <= e.horodatage <= alerte.fin) \
                and valeur(e, regle.grouper_par) == cle_groupe and correspond(e, esc["si_suivi_de"]):
            if ORDRE_SEVERITE[esc["severite"]] > ORDRE_SEVERITE[alerte.severite]:
                alerte.severite = esc["severite"]
            alerte.attack += [t for t in esc["attack"] if t not in alerte.attack]
            qui = f" sur le compte '{e.utilisateur}'" if e.utilisateur else ""
            alerte.escalade = (f"{e.action}{qui} à {e.horodatage:%H:%M:%S} "
                               f"depuis {cle_groupe} ({e.reference})")
            alerte.references.append(e.reference)
            return


def appliquer_regle(regle, evenements):
    """Applique une règle à la liste des événements et renvoie ses alertes."""
    # 1. FILTRER
    selection = [e for e in evenements if correspond(e, regle.filtre)]
    # 2. GROUPER
    groupes = {}
    for e in selection:
        cle = valeur(e, regle.grouper_par)
        if cle is not None:
            groupes.setdefault(cle, []).append(e)

    alertes = []
    for cle, groupe in groupes.items():
        groupe.sort(key=lambda e: e.horodatage)
        # 3. MESURER dans la fenêtre glissante et 4. COMPARER au seuil
        for periode, valeur_max in periodes_en_alerte(groupe, regle):
            alerte = Alerte(
                regle_id=regle.id, titre=regle.titre, description=regle.description,
                severite=regle.severite, attack=list(regle.attack),
                groupe={regle.grouper_par: cle},
                debut=periode[0].horodatage, fin=periode[-1].horodatage,
                nombre_evenements=len(periode),
                mesure="événements" if regle.mesure == "nombre" else f"{regle.champ_mesure} distincts",
                valeur=valeur_max, seuil=regle.seuil, fenetre_s=regle.fenetre_s,
                details=_resume_details(periode), iocs=_iocs(regle, cle),
                references=[e.reference for e in periode],
            )
            _appliquer_escalade(alerte, regle, cle, evenements)   # 5. ESCALADER
            alertes.append(alerte)
    return alertes


def detecter(evenements, regles):
    """Applique toutes les règles ; renvoie les alertes triées par heure de début."""
    if isinstance(regles, (str, bytes)) or hasattr(regles, "is_dir"):
        regles = charger_regles(regles)
    alertes = []
    for regle in regles:
        alertes += appliquer_regle(regle, evenements)
    alertes.sort(key=lambda a: (a.debut, -ORDRE_SEVERITE[a.severite]))
    return alertes