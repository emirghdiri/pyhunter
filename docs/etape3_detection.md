# Étape 3 · Détection

## Objectif

Décider, à partir des événements normalisés, s'il y a eu une attaque. Les
règles sont décrites dans des fichiers **YAML** séparés du code (`rules/`) :
un analyste peut changer un seuil ou ajouter une règle sans toucher au Python.

| Fichier | Rôle |
|---|---|
| `rules/scan_ports.yaml`, `rules/bruteforce_ssh.yaml`, `rules/bruteforce_rdp.yaml`, `rules/dns_suspect.yaml` | Les 4 règles |
| `pyhunter/detection/regles.py` | Chargement et validation des règles |
| `pyhunter/detection/engine.py` | Moteur : filtre, regroupement, fenêtre glissante, seuil, escalade |
| `pyhunter/mitre.py` | Noms et liens des techniques MITRE ATT&CK |
| `pyhunter/models.py` | Classe `Alerte` (résultat d'une règle) |

## Format d'une règle

```yaml
- id: BF-001
  titre: Brute force SSH
  filtre: {categorie: authentification, action: echec, protocole: SSH}   # événements concernés
  grouper_par: ip_src          # on compte par adresse IP source
  mesure: nombre               # ou "distincts <champ>", ex. distincts port_dst
  seuil: 10                    # alerte à partir de 10...
  fenetre: 60s                 # ... dans une fenêtre de 60 secondes
  severite: haute
  attack: [T1110]
  escalade:                    # aggravation si une connexion réussie suit
    si_suivi_de: {categorie: authentification, action: succes, protocole: SSH}
    dans: 5min
    severite: critique
    attack: [T1078]
```

Les règles sont **validées** au chargement : champ inconnu ou manquant,
sévérité invalide, identifiant ATT&CK mal formé ou durée illisible provoquent
une erreur claire qui indique le fichier et la règle en cause.

## Fonctionnement du moteur

1. **Filtrer** les événements qui correspondent au filtre (égalité, liste de
   valeurs, ou bornes `{min, max}`).
2. **Grouper** par le champ indiqué (IP source, domaine parent…).
3. **Mesurer** dans une **fenêtre de temps glissante** : le nombre d'événements
   ou le nombre de valeurs distinctes (ex. ports différents).
4. **Comparer au seuil** : si la mesure l'atteint, une alerte est créée.
5. **Escalader** si l'événement aggravant décrit dans la règle suit.

Champs calculés pour le DNS : `sous_domaine` (première étiquette),
`longueur_sous_domaine`, `entropie_sous_domaine` (entropie de Shannon) et
`domaine_parent` (ex. `lab-c2.test`).

## Les 4 règles

| Règle | Condition | Fenêtre | Sévérité | ATT&CK |
|---|---|---|---|---|
| SCAN-001 | ≥ 100 ports distincts visés par des SYN, par IP source | 60 s | moyenne | T1046 |
| BF-001 | ≥ 10 échecs d'authentification **SSH**, par IP source ; critique si un succès SSH suit dans les 5 min | 60 s | haute → critique | T1110 (+ T1078) |
| BF-002 | ≥ 10 échecs d'ouverture de session **RDP** (4625, LogonType 10), par IP source ; critique si un succès RDP suit dans les 5 min | 60 s | haute → critique | T1110 (+ T1078, T1021.001) |
| DNS-001 | ≥ 5 requêtes vers un même domaine parent dont le sous-domaine a ≥ 12 caractères et une entropie ≥ 3,2 bits | 10 min | haute | T1071.004 |

### Réglage du seuil d'entropie

Le seuil initialement prévu (3,3 bits) laissait passer **1 requête sur 20** : le
nom aléatoire `8ic8bbi4wire8qjn` n'a qu'une entropie de 3,28 (certains caractères
s'y répètent par hasard). Le seuil a été abaissé à **3,2 bits**, qui reste
nettement au-dessus des noms légitimes du scénario (maximum 3,0 pour `security`,
d'ailleurs exclu par la longueur minimale de 12 caractères).

## Résultats sur le scénario

Commande : `python -m pyhunter.detection --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx`

| Alerte | Sévérité | Résultat |
|---|---|---|
| SCAN-001 | moyenne | 10.0.0.66 → 1 024 ports distincts en 5 s |
| BF-001 | **critique** | 10.0.0.66 → 30 échecs en 43 s sur 5 comptes, **suivis d'une connexion réussie sur `admin` à 09:08:10** |
| DNS-001 | haute | 10.0.0.10 → 20 requêtes vers `lab-c2.test` en 9 min 30 |
| BF-002 | haute | 10.0.0.66 → 25 échecs RDP en 48 s sur 5 comptes de `WIN-SRV01` ; aucun succès, donc pas d'escalade |

Les 4 attaques de `ground_truth.json` sont détectées, avec les bons chiffres, et
**aucun faux positif** : les échecs isolés de l'administrateur (10.0.0.20, en SSH et en RDP) et les
requêtes DNS légitimes ne déclenchent rien.

Chaque alerte contient la liste de ses **preuves** (références `pcap#…`,
`auth.log#…` et `evtx#…`) et ses **indicateurs de compromission** (IP de l'attaquant,
domaine C2), qui seront vérifiés à l'étape d'enrichissement.

## Validation (pytest)

`tests/test_detection.py` : 17 tests (45 au total). Ils vérifient le chargement
et la validation des règles, les durées, l'entropie, la détection des 3 attaques
comparée à la vérité terrain, l'escalade, l'absence de faux positifs, la
traçabilité des preuves, le comportement de la fenêtre glissante (10 échecs en
45 s → alerte ; 10 échecs étalés sur 9 min → rien) et le fait qu'un seuil se
modifie dans le YAML sans toucher au code.

La source Windows ajoute `tests/test_evtx.py` (12 tests) : validité du fichier
.evtx (signatures et CRC32), lecture des événements, conversion du XML Windows,
normalisation RDP, détection de BF-002, séparation SSH / RDP entre BF-001 et
BF-002, escalade RDP et commande finale avec les trois sources. **85 tests au total.**

Pourquoi `protocole: SSH` dans BF-001 : sans ce filtre, les échecs RDP de la même
IP seraient comptés par la règle SSH. Chaque règle ne regarde que son protocole.
