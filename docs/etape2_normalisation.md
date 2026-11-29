# Étape 2 · Normalisation

## Objectif

Après l'ingestion, chaque source produit des enregistrements aux champs
différents (un paquet a des flags TCP, une ligne d'auth.log a un utilisateur et
un PID…). La normalisation les convertit tous vers un **schéma commun unique**,
la classe `Event`, puis les fusionne dans une **chronologie unifiée** triée par heure.

Intérêt : les règles de détection (étape suivante) ne travaillent que sur des
`Event`. Elles sont écrites une seule fois et fonctionnent quelle que soit la
source ; l'ajout de la source Windows (EVTX) n'a demandé qu'un nouveau
convertisseur (`normaliser_evtx`), sans toucher au moteur de détection.

| Fichier | Rôle |
|---|---|
| `pyhunter/models.py` | Définition du schéma commun `Event` (dataclass Python) |
| `pyhunter/normalisation/normalizer.py` | Conversion brut → `Event`, fusion et tri |

## Le schéma commun `Event`

| Champ | Type | Description | PCAP | auth.log |
|---|---|---|---|---|
| `horodatage` | datetime UTC | Date et heure de l'événement | heure du paquet | heure de la ligne |
| `source` | texte | Fichier d'origine | `pcap` | `auth.log` |
| `categorie` | texte | `reseau`, `dns`, `authentification`, `systeme` | réseau ou dns | authentification ou systeme |
| `action` | texte | Ce qui s'est passé (voir tableau suivant) | déduite des flags TCP | échec, succès… |
| `ip_src` / `ip_dst` | texte | Adresses IP (validées) | couche IP | IP du client / — |
| `port_src` / `port_dst` | entier | Ports | couche TCP/UDP | port client / 22 |
| `protocole` | texte | TCP, UDP, SSH | couche IP | SSH |
| `utilisateur` | texte | Compte visé | — | utilisateur |
| `domaine` | texte | Nom DNS demandé (minuscules) | requête DNS | — |
| `hote` | texte | Machine qui a écrit le journal | — | `srv-web01` |
| `details` | dictionnaire | Champs propres à la source (flags, PID, message…) | flags, taille | programme, PID, message |
| `reference` | texte | Lien vers la donnée brute (traçabilité) | `pcap#1234` | `auth.log#12` |

## Règles de conversion

| Donnée brute | Action normalisée |
|---|---|
| Paquet TCP avec flag SYN seul | `tentative_connexion` |
| Paquet TCP SYN + ACK | `connexion_acceptee` (port ouvert) |
| Paquet TCP avec flag RST | `connexion_refusee` (port fermé) |
| Autre paquet TCP / UDP | `trafic` |
| Requête DNS | `requete_dns` (catégorie `dns`) |
| Ligne `Failed password` | `echec` |
| Ligne `Accepted password` | `succes` |
| Ligne `Invalid user` | `utilisateur_invalide` |
| Autre ligne (CRON, sudo, PAM) | `autre` (catégorie `systeme`) |
| Événement Windows 4625 / 4624 / 4634 | `echec` / `succes` / `deconnexion` (catégorie `authentification`) |

Pour un événement Windows : `source = evtx`, `hote` = nom de la machine,
`utilisateur` = compte visé, `ip_src` / `port_src` = poste distant ; si le
LogonType vaut 10, `protocole = RDP` et `port_dst = 3389`. L'identifiant
d'événement, le LogonType et les codes d'erreur sont conservés dans `details`.
La référence de traçabilité est `evtx#<numéro d'enregistrement>`.

Contrôles de qualité appliqués : toutes les dates sont converties en **UTC** ;
les adresses IP sont **validées** (une IP invalide devient vide) ; les domaines
sont mis en **minuscules** ; une source inconnue provoque une erreur explicite.

## Résultats sur les données du scénario

Commande : `python -m pyhunter.normalisation --pcap data/attack.pcap --authlog data/auth.log`

- **2 342 événements** normalisés (2 303 du PCAP + 39 de l'auth.log), tous au même format.
- Répartition des actions : 1 086 tentatives de connexion, 1 022 connexions
  refusées (ports fermés), 64 connexions acceptées, 60 requêtes DNS, 31 échecs
  et 2 succès d'authentification.

### Corrélation des deux sources

La chronologie unifiée de l'attaquant (`--ip 10.0.0.66 --sans-scan`) montre
le brute force vu **des deux côtés** : chaque tentative de connexion au port 22
dans le PCAP est immédiatement suivie de la ligne `echec` correspondante dans
l'auth.log, avec le **même port source** (51000, 51002, 51004…). Cette
corrélation n'est possible que parce que les deux sources partagent le même schéma.

## Validation (pytest)

`tests/test_normalisation.py` : 16 tests, tous réussis (28 au total avec
l'ingestion). Ils vérifient notamment que toutes les sources ont exactement le
même schéma, que la chronologie est triée et en UTC, la traduction des flags
TCP, la corrélation PCAP ↔ auth.log, et la robustesse (IP invalide, date sans
fuseau, source inconnue).
