# Étape 0 · Scénario d'attaque et données synthétiques

## Objectif

Disposer de traces réalistes contenant une attaque connue, pour développer et
valider PyHunter. Conformément à la contrainte de la fiche projet, aucune donnée
réelle n'est utilisée : les traces sont fabriquées par le script
`data/generate_data.py` (paquets construits avec scapy puis écrits avec `wrpcap`,
sans émission sur le réseau). La graine aléatoire est fixe (`SEED = 42`) : les
fichiers sont identiques à chaque exécution, ce qui rend les tests reproductibles.

## Environnement simulé

| Rôle | Adresse IP | Remarque |
|---|---|---|
| Victime `srv-web01` | 10.0.0.10 | Serveur Linux, SSH (22) et HTTP (80) ouverts |
| Attaquant | 10.0.0.66 | Machine du labo |
| Administrateur légitime | 10.0.0.20 | Utilisateur `ahmed` |
| Résolveur DNS interne | 10.0.0.1 | |
| Sites web externes | 203.0.113.0/24, 198.51.100.0/24 | Plages réservées à la documentation (RFC 5737) |
| Domaine C2 | `lab-c2.test` | TLD réservé `.test` (RFC 2606) |

## Chronologie de l'attaque (20/11/2026, UTC)

| Heure | Événement | Source | MITRE ATT&CK |
|---|---|---|---|
| 09:00 – 09:20 | Trafic normal : DNS, HTTPS, tâches CRON | PCAP, auth.log | — |
| 09:02:00 | Connexion SSH légitime de `ahmed` (après une faute de frappe) | auth.log | — |
| 09:05:00 | Scan SYN des ports 1 à 1024 de la victime en ~5 s ; ports 22 et 80 ouverts | PCAP | T1046 – Network Service Discovery |
| 09:07:00 | Brute force SSH : 30 échecs en 45 s sur `root`, `admin`, `ubuntu`, `test`, `oracle` | auth.log, PCAP | T1110 – Brute Force |
| 09:08:10 | Connexion réussie de l'attaquant sur le compte `admin` | auth.log | T1078 – Valid Accounts |
| 09:15:00 | 20 requêtes DNS TXT vers des sous-domaines aléatoires de `lab-c2.test`, une toutes les 30 s | PCAP | T1071.004 – Application Layer Protocol: DNS |

## Fichiers produits

| Fichier | Contenu |
|---|---|
| `data/attack.pcap` | 2 303 paquets : trafic normal + scan + connexions SSH + balises DNS |
| `data/auth.log` | 39 lignes au format syslog Ubuntu (sshd, CRON, sudo) |
| `data/ground_truth.json` | Liste des 3 attaques cachées (réponse attendue pour les tests) |

## Pourquoi ce scénario

- Il couvre les **3 détections minimales** exigées : scan de ports, brute force, DNS suspect.
- Il mélange l'attaque à du **trafic légitime** (dont un échec de mot de passe isolé
  de l'administrateur) pour vérifier que l'outil ne produit pas de faux positifs.
- Il suit une logique de **Kill Chain** : reconnaissance (scan) → accès initial
  (brute force puis connexion réussie) → commande et contrôle (DNS).
