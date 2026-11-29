r"""
Ingestion de l'auth.log : lecture d'un journal d'authentification Linux.

Format syslog d'une ligne :
    Nov 20 09:07:01 srv-web01 sshd[2101]: Failed password for admin from 10.0.0.66 port 51002 ssh2
    \_____________/ \_______/ \__/ \__/  \____________________________________________________/
       horodatage     machine  prog  pid                         message

Le syslog n'indique pas l'année : on la passe en paramètre (par défaut,
l'année en cours).
"""

import re
from datetime import datetime, timezone
from pathlib import Path

# En-tête commun à toutes les lignes syslog
RE_ENTETE = re.compile(
    r"^(?P<mois>[A-Z][a-z]{2})\s+(?P<jour>\d{1,2})\s+(?P<heure>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<machine>\S+)\s+(?P<programme>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

# Messages SSH reconnus : (type d'action, expression régulière)
MOTIFS_SSH = [
    ("echec", re.compile(rf"^Failed (?P<methode>password|publickey) for (?:(?P<invalide>invalid user) )?(?P<utilisateur>\S+) from {IP} port (?P<port>\d+)")),
    ("succes", re.compile(rf"^Accepted (?P<methode>password|publickey) for (?P<utilisateur>\S+) from {IP} port (?P<port>\d+)")),
    ("utilisateur_invalide", re.compile(rf"^Invalid user (?P<utilisateur>\S+) from {IP}(?: port (?P<port>\d+))?")),
]


def analyser_ligne(ligne, annee=None, numero=None):
    """
    Analyse une ligne d'auth.log. Renvoie un dictionnaire brut,
    ou None si la ligne ne respecte pas le format syslog.
    """
    m = RE_ENTETE.match(ligne.strip())
    if not m:
        return None
    annee = annee or datetime.now().year
    horodatage = datetime.strptime(
        f"{annee} {m['mois']} {int(m['jour']):02d} {m['heure']}", "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=timezone.utc)

    enregistrement = {
        "source": "auth.log",
        "numero": numero,                       # n° de ligne dans le fichier
        "horodatage": horodatage,
        "machine": m["machine"],
        "programme": m["programme"],
        "pid": int(m["pid"]) if m["pid"] else None,
        "action": "autre",                      # echec, succes, utilisateur_invalide ou autre
        "utilisateur": None,
        "utilisateur_invalide": False,
        "ip_src": None,
        "port_src": None,
        "methode": None,
        "message": m["message"],
    }

    if m["programme"] == "sshd":
        for action, motif in MOTIFS_SSH:
            r = motif.match(m["message"])
            if r:
                d = r.groupdict()
                enregistrement.update({
                    "action": action,
                    "utilisateur": d.get("utilisateur"),
                    "utilisateur_invalide": bool(d.get("invalide")) or action == "utilisateur_invalide",
                    "ip_src": d.get("ip"),
                    "port_src": int(d["port"]) if d.get("port") else None,
                    "methode": d.get("methode"),
                })
                break
    return enregistrement


def lire_authlog(chemin, annee=None, stats=None):
    """
    Lit un fichier auth.log. Les lignes illisibles sont ignorées ; si un
    dictionnaire `stats` est fourni, leur nombre y est noté (clé "lignes_ignorees").
    """
    chemin = Path(chemin)
    if not chemin.exists():
        raise FileNotFoundError(f"auth.log introuvable : {chemin}")
    enregistrements, ignorees = [], 0
    with open(chemin, encoding="utf-8", errors="replace") as f:
        for numero, ligne in enumerate(f, start=1):
            if not ligne.strip():
                continue
            e = analyser_ligne(ligne, annee=annee, numero=numero)
            if e is None:
                ignorees += 1
            else:
                enregistrements.append(e)
    if stats is not None:
        stats["lignes_ignorees"] = ignorees
    return enregistrements
