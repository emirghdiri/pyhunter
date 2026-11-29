# Étape 1 · Ingestion

## Objectif

Lire les fichiers bruts (capture réseau et journal d'authentification) et en
extraire les champs utiles à la détection, sous forme d'**enregistrements bruts**
(dictionnaires Python). L'unification vers un schéma commun est faite à l'étape
suivante (normalisation) : chaque étape a une seule responsabilité.

| Module | Entrée | Technique |
|---|---|---|
| `pyhunter/ingestion/pcap_reader.py` | `data/attack.pcap` | Bibliothèque scapy (`PcapReader`, lecture paquet par paquet) |
| `pyhunter/ingestion/authlog_reader.py` | `data/auth.log` | Expressions régulières (module `re`) |
| `pyhunter/ingestion/evtx_reader.py` | `data/security.evtx` | Bibliothèque python-evtx (décodage binaire → XML), puis `xml.etree` |

## Lecture du PCAP

Le PCAP est lu avec `PcapReader`, qui parcourt le fichier paquet par paquet
sans tout charger en mémoire (utile pour de grosses captures). Pour chaque
paquet IP, on extrait :

| Champ | Origine dans le paquet | Utilité |
|---|---|---|
| `horodatage` | heure de capture (`paquet.time`), convertie en UTC | chronologie, fenêtres de temps |
| `ip_src`, `ip_dst` | couche IP | qui parle à qui |
| `protocole` | champ `proto` de l'IP (6 = TCP, 17 = UDP) | filtrage |
| `port_src`, `port_dst` | couche TCP ou UDP | services visés (scan) |
| `flags_tcp` | couche TCP (`S`, `SA`, `RA`…) | un SYN seul = tentative de connexion (scan) |
| `requete_dns` | couche DNS, si c'est une requête (`qr = 0`) | domaines suspects |

Les paquets non IP sont ignorés.

## Lecture de l'auth.log

Chaque ligne syslog est découpée par une première expression régulière (en-tête),
puis le message `sshd` est comparé à trois motifs :

| Motif | Exemple de message | Action |
|---|---|---|
| `Failed password for [invalid user] X from IP port N` | `Failed password for root from 10.0.0.66 port 51000 ssh2` | `echec` |
| `Accepted password for X from IP port N` | `Accepted password for admin from 10.0.0.66 port 51060 ssh2` | `succes` |
| `Invalid user X from IP` | `Invalid user test from 10.0.0.66` | `utilisateur_invalide` |

Les autres lignes (CRON, sudo, ouverture de session PAM) sont conservées avec
l'action `autre`. Les lignes qui ne respectent pas le format syslog sont
**ignorées et comptées**, sans arrêter l'outil.

Le format syslog ne contient pas l'année : elle est fournie par l'option
`--annee` (par défaut, l'année en cours).

### Exemple : ligne brute → enregistrement

```
Nov 20 09:07:01 srv-web01 sshd[2101]: Failed password for admin from 10.0.0.66 port 51002 ssh2
```

```
horodatage = 2026-11-20 09:07:01+00:00   machine = srv-web01   programme = sshd
pid = 2101   action = echec   utilisateur = admin   ip_src = 10.0.0.66
port_src = 51002   methode = password
```

## Lecture de l'EVTX (journal de sécurité Windows)

python-evtx décode chaque enregistrement du fichier binaire en XML ; le XML est
ensuite lu avec `xml.etree.ElementTree`. On garde les événements
d'authentification :

| Événement | Signification | Action |
|---|---|---|
| 4624 | Ouverture de session réussie | `succes` |
| 4625 | Échec d'ouverture de session | `echec` |
| 4634 | Fermeture de session | `deconnexion` |

Champs extraits : heure (`TimeCreated`), machine (`Computer`), compte
(`TargetUserName`), IP et port source (`IpAddress`, `IpPort`), type d'ouverture
(`LogonType` : 10 = Bureau à distance RDP, 5 = service…), poste de l'attaquant
(`WorkstationName`) et codes d'erreur (`Status`, `SubStatus` : 0xc000006a = mauvais
mot de passe, 0xc0000064 = compte inexistant). Une IP `-` (session locale) devient vide.

## Résultats sur les données du scénario

Commande : `python -m pyhunter.ingestion --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx`

| Source | Résultat |
|---|---|
| PCAP | 2 303 paquets IP (2 203 TCP, 100 UDP), 60 requêtes DNS, de 09:00:31 à 09:24:30 UTC |
| PCAP | IP la plus active après la victime : 10.0.0.66 avec 1 055 paquets (premier indice du scan) |
| auth.log | 39 lignes, 0 ignorée : 31 échecs, 2 succès, 6 autres |
| auth.log | 30 des 31 échecs viennent de 10.0.0.66 (premier indice du brute force) |
| EVTX | 35 événements de `WIN-SRV01.lab.test` : 26 échecs 4625, 8 succès 4624, 1 déconnexion 4634 |
| EVTX | 25 des 26 échecs viennent de 10.0.0.66 en RDP (LogonType 10) |

## Validation (pytest)

`tests/test_ingestion.py` contient 12 tests, tous réussis. Ils vérifient
notamment :
- le nombre de paquets et de lignes lus ;
- que les 1 024 ports du scan et les 20 requêtes DNS vers `lab-c2.test` sont
  retrouvés (comparaison avec `data/ground_truth.json`) ;
- l'extraction exacte des champs d'une ligne d'échec, y compris « invalid user » ;
- la robustesse : fichier absent → erreur claire ; ligne corrompue → ignorée et comptée.
