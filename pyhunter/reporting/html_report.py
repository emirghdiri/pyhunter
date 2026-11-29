"""
Étape 5 du pipeline (2/2) : rapport HTML.

Le rapport HTML est destiné à l'analyste : une seule page autonome (sans
dépendance externe), lisible dans n'importe quel navigateur et imprimable.
Le modèle de page est dans templates/rapport.html ; ce module le remplit avec
le contenu du rapport. Toutes les valeurs sont échappées (html.escape) pour
qu'un nom de domaine piégé ne puisse pas injecter de code dans la page.
"""

from html import escape
from pathlib import Path
from string import Template

MODELE = Path(__file__).resolve().parent / "templates" / "rapport.html"
STATUTS = {"verifie": "vérifié (API)", "cache": "cache local", "non_applicable": "non applicable",
           "non_verifie": "non vérifié", "erreur": "erreur"}


def e(valeur):
    """Échappe une valeur pour l'insérer sans risque dans la page HTML."""
    return escape("" if valeur is None else str(valeur))


def badge(severite):
    return f'<span class="badge {e(severite)}">{e(severite)}</span>'


def _heure(dt):
    return dt.strftime("%H:%M:%S") if dt else ""


def _principaux(details, champ, n=5):
    if champ not in details:
        return ""
    d = details[champ]
    texte = ", ".join(f"{k} ({v})" for k, v in list(d["principaux"].items())[:n])
    return texte + (f" … ({d['distincts']} au total)" if d["distincts"] > n else "")


def _alerte(a):
    lignes = [("Groupe", ", ".join(f"{k} = {v}" for k, v in a["groupe"].items())),
              ("Période (UTC)", f"{a['debut'][11:19]} → {a['fin'][11:19]}"),
              ("Mesure", f"{a['valeur']} {a['mesure']} (seuil {a['seuil']} en {a['fenetre_s']:g} s)")]
    for champ, nom in (("ip_src", "Machine(s) source"), ("utilisateur", "Comptes visés"),
                       ("port_dst", "Ports visés"), ("domaine", "Domaines"), ("ip_dst", "Cibles"),
                       ("hote", "Machine visée")):
        if champ in a["groupe"] or (champ == "port_dst" and a["regle_id"] != "SCAN-001"):
            continue
        texte = _principaux(a["details"], champ, 3 if champ == "domaine" else 5)
        if texte:
            lignes.append((nom, texte))
    techniques = ", ".join(f'<a href="{e(t["url"])}">{e(t["id"])}</a> {e(t["nom"])}'
                           for t in a["attack_details"])
    preuves = ", ".join(a["references"][:5]) + (f" … ({len(a['references'])} références)"
                                                 if len(a["references"]) > 5 else "")
    html = [f'<div class="alerte s-{e(a["severite"])}">',
            f'<h3>{badge(a["severite"])} {e(a["regle_id"])} – {e(a["titre"])}</h3>',
            f'<p class="desc">{e(a["description"])}</p><dl>',
            f"<dt>MITRE ATT&amp;CK</dt><dd>{techniques}</dd>"]
    html += [f"<dt>{e(n)}</dt><dd>{e(v)}</dd>" for n, v in lignes]
    if a["escalade"]:
        html.append(f'<dt>Escalade</dt><dd><span class="escalade">{e(a["escalade"])}</span></dd>')
    html.append(f'<dt>Preuves</dt><dd class="mono">{e(preuves)}</dd></dl></div>')
    return "\n".join(html)


def _ioc(r):
    rep = r.get("reponse") or {}
    detail = r["raison"]
    if rep.get("trouve"):
        total = rep["malveillant"] + rep["suspect"] + rep["sain"] + rep["non_detecte"]
        contexte = ", ".join(str(x) for x in (rep.get("pays"), rep.get("proprietaire")) if x)
        detail = f"{rep['malveillant']}/{total} moteurs malveillant · {contexte} · {r['raison']}"
    verdict = r["verdict"] or "aucun"
    return (f"<tr><td>{e(r['type'])}</td><td class='mono'>{e(r['valeur'])}</td>"
            f"<td>{e(STATUTS.get(r['statut'], r['statut']))}</td>"
            f"<td class='v-{e(verdict)}'>{e(r['verdict'] or '–')}</td><td>{e(detail)}</td></tr>")


def generer_html(contenu):
    """Remplit le modèle de page avec le contenu du rapport et renvoie le HTML."""
    resume, sources = contenu["resume"], contenu["sources"]
    periode = ""
    if sources["debut"]:
        periode = f"{sources['debut']:%d/%m/%Y %H:%M} → {sources['fin']:%H:%M} UTC"
    valeurs = {
        "genere_le": e(f"{contenu['genere_le']:%d/%m/%Y %H:%M} UTC"),
        "mode": e(contenu["mode"]),
        "sources": e(", ".join(contenu["sources"]["fichiers"])),
        "version": e(contenu["version"]),
        "nb_alertes": resume["alertes"],
        "repartition": " ".join(f"<span>{badge(s)} {n}</span>" for s, n in resume["par_severite"].items() if n),
        "severite_max": badge(resume["severite_max"]) if resume["severite_max"] else "–",
        "nb_evenements": f"{sources['evenements']:,}".replace(",", " "),
        "periode": e(periode),
        "nb_iocs": resume["iocs"],
        "alertes": "\n".join(_alerte(a) for a in contenu["alertes"]) or "<p>Aucune alerte.</p>",
        "mitre": "\n".join(f'<tr><td><a href="{e(t["url"])}">{e(t["id"])}</a></td><td>{e(t["nom"])}</td>'
                           f'<td>{e(t["tactique"])}</td><td>{e(", ".join(t["alertes"]))}</td></tr>'
                           for t in contenu["mitre_attack"]),
        "iocs": "\n".join(_ioc(r) for r in contenu["iocs"]) or "<tr><td colspan='5'>Aucun IOC.</td></tr>",
        "chronologie": "\n".join(f"<tr><td>{_heure(l['horodatage'])}</td><td>{badge(l['severite'])} {e(l['regle'])}</td>"
                                 f"<td>{e(l['texte'])}</td></tr>" for l in contenu["chronologie"]),
        "regles": "\n".join(f"<tr><td>{e(r['id'])}</td><td>{e(r['titre'])}</td><td>{e(r['condition'])}</td>"
                            f"<td>{badge(r['severite'])}</td><td>{e(', '.join(r['attack']))}</td></tr>"
                            for r in contenu["regles"]),
    }
    return Template(MODELE.read_text(encoding="utf-8")).safe_substitute(valeurs)


def ecrire_html(contenu, chemin):
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(generer_html(contenu), encoding="utf-8")
    return chemin
