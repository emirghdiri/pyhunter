"""
Étape 5 du pipeline (1/2) : rapport JSON.

Le rapport JSON contient toutes les informations de l'analyse dans un format
lisible par une machine (import dans un autre outil, archivage, SIEM...).
"""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .. import mitre
from ..models import ORDRE_SEVERITE

VERSION = "1.0"


def chronologie(alertes, evenements):
    """Événements clés de l'attaque, triés par heure : début/fin de chaque alerte et escalades."""
    par_reference = {e.reference: e for e in evenements}
    lignes = []
    for a in alertes:
        lignes.append({"horodatage": a.debut, "regle": a.regle_id, "severite": a.severite,
                       "texte": f"Début : {a.titre} ({a.nombre_evenements} événements)"})
        if a.fin != a.debut:
            lignes.append({"horodatage": a.fin, "regle": a.regle_id, "severite": a.severite,
                           "texte": f"Fin : {a.titre}"})
        if a.escalade and a.references and a.references[-1] in par_reference:
            e = par_reference[a.references[-1]]
            lignes.append({"horodatage": e.horodatage, "regle": a.regle_id, "severite": a.severite,
                           "texte": f"Escalade : {a.escalade}"})
    lignes.sort(key=lambda l: l["horodatage"])
    return lignes


def construire(alertes, evenements, regles, resultats_ioc, sources, hors_ligne=False):
    """Assemble le contenu du rapport sous forme de dictionnaire (utilisé par JSON et HTML)."""
    par_severite = Counter(a.severite for a in alertes)
    techniques = {}
    for a in alertes:
        for t in a.attack:
            techniques.setdefault(t, dict(mitre.decrire(t), alertes=[]))["alertes"].append(a.regle_id)

    return {
        "outil": "PyHunter",
        "version": VERSION,
        "genere_le": datetime.now(timezone.utc),
        "mode": "hors ligne" if hors_ligne else "en ligne",
        "sources": {
            "fichiers": sources,
            "evenements": len(evenements),
            "debut": evenements[0].horodatage if evenements else None,
            "fin": evenements[-1].horodatage if evenements else None,
            "par_source": dict(Counter(e.source for e in evenements)),
        },
        "regles": [{"id": r.id, "titre": r.titre, "condition": r.condition_lisible(),
                    "severite": r.severite, "attack": r.attack} for r in regles],
        "resume": {
            "alertes": len(alertes),
            "par_severite": {s: par_severite.get(s, 0) for s in sorted(ORDRE_SEVERITE, key=ORDRE_SEVERITE.get, reverse=True)},
            "severite_max": max((a.severite for a in alertes), key=ORDRE_SEVERITE.get, default=None),
            "iocs": len(resultats_ioc),
        },
        "mitre_attack": sorted(techniques.values(), key=lambda t: t["id"]),
        "alertes": [dict(a.vers_dict(), attack_details=[mitre.decrire(t) for t in a.attack]) for a in alertes],
        "iocs": list(resultats_ioc.values()),
        "chronologie": chronologie(alertes, evenements),
    }


def _serialiser(objet):
    if isinstance(objet, datetime):
        return objet.isoformat()
    raise TypeError(f"Type non sérialisable : {type(objet).__name__}")


def ecrire_json(contenu, chemin):
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(json.dumps(contenu, indent=2, ensure_ascii=False, default=_serialiser), encoding="utf-8")
    return chemin
