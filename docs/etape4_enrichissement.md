# Étape 4 · Enrichissement des IOC

## Objectif

Vérifier la réputation des indicateurs de compromission (IOC) des alertes,
adresses IP et domaines, auprès de **VirusTotal**, avec un **cache local** et
un **mode hors ligne**, comme l'exige la fiche projet.

| Fichier | Rôle |
|---|---|
| `pyhunter/enrichment/cache.py` | Cache JSON (un fichier par IOC, validité 7 jours) |
| `pyhunter/enrichment/virustotal.py` | Client de l'API VirusTotal v3 (bibliothèque standard `urllib`) |
| `pyhunter/enrichment/enrichisseur.py` | Décision cache / API / hors ligne et calcul du verdict |

## Fonctionnement

Pour chaque IOC (vérifié une seule fois, même s'il apparaît dans plusieurs alertes) :

1. **Non applicable** : adresse privée ou réservée (`ipaddress.is_global` faux) ou
   domaine réservé (`.test`, `.example`…). Aucun service ne les connaît.
2. **Cache** : réponse déjà connue et de moins de 7 jours.
3. **Non vérifié** : mode `--hors-ligne` ou absence de clé API.
4. **Vérifié** : appel à l'API, puis mise en cache. En cas d'erreur (clé invalide
   → 401, quota → 429, réseau), le statut est **erreur** et l'analyse continue.

La clé API est lue dans la variable `VT_API_KEY` ou le fichier `.env`, exclu de Git.
Le client attend 15 s entre deux appels (quota gratuit : 4 requêtes par minute).

## Verdict

| Verdict | Règle |
|---|---|
| malveillant | ≥ 3 moteurs « malicious » |
| suspect | ≥ 2 détections (malicious + suspicious) |
| sain | 0 ou 1 détection |
| inconnu | IOC absent de VirusTotal |

Une détection isolée est traitée comme un **faux positif probable** : lors des
tests, 1 moteur sur 92 jugeait malveillant le serveur DNS de Google (8.8.8.8).

## Résultats

Les IOC du scénario (10.0.0.66 et `lab-c2.test`) sont **non applicables** : ce sont
une adresse privée et un domaine réservé. La démonstration de l'API et du cache est
faite sur des IOC publics : `8.8.8.8` et `google.com` (1er appel : API ; 2e appel : cache ;
en mode hors ligne : cache pour l'IOC connu, « non vérifié » pour un IOC inconnu).

## Validation

`tests/test_enrichissement.py` : 20 tests, **sans aucun appel réseau** (un faux client
remplace l'API). Ils vérifient les IOC non applicables, le verdict, le cache et son
expiration, l'enchaînement API puis cache, le mode hors ligne, la gestion des erreurs
(jamais mises en cache), la lecture de la clé dans `.env` et l'enrichissement du scénario.
