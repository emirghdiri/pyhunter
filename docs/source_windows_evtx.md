# Source Windows : journaux EVTX et force brute RDP

La fiche demande de lire les journaux d'authentification **auth.log et EVTX** et
de détecter la force brute **SSH/RDP**. Cette page décrit la partie Windows.

## 1. Fabriquer un .evtx synthétique (`data/evtx_writer.py`)

Python sait **lire** les .evtx (python-evtx) mais aucune bibliothèque ne sait les
**écrire**. Comme la fiche interdit les données réelles, PyHunter contient un petit
écrivain qui produit le vrai format binaire Windows (spécification Microsoft MS-EVEN6) :

| Partie | Taille | Contenu |
|---|---|---|
| En-tête du fichier | 4 Ko | signature `ElfFile`, nombre de chunks, CRC32 |
| Chunk | 64 Ko | signature `ElfChnk`, numéros des enregistrements, 2 CRC32 |
| Enregistrement | variable | signature `**`, numéro, heure, événement en **Binary XML** |

Comme Windows, chaque type d'événement (4624, 4625, 4634) est décrit **une fois**
par un modèle XML à « trous » (substitutions typées : texte, entier, FILETIME,
GUID…) ; chaque enregistrement ne contient que les valeurs des trous.

Les champs de `<EventData>` sont écrits **dans l'ordre officiel de Microsoft**
(4624 version 2 : 27 champs ; 4625 version 0 : 21 champs ; 4634 version 0 : 5 champs).
C'est indispensable : l'Observateur d'événements construit le message lisible
(« An account failed to log on… ») en remplissant ses rubriques **par position**.
Une première version, qui n'écrivait que 12 champs, affichait le compte visé à la
place du compte « Subject » et le code d'erreur à la place du « Logon ID » : le test
`test_champs_dans_l_ordre_officiel` empêche désormais ce défaut.

Le fichier produit est vérifié par trois lecteurs indépendants (python-evtx, le
lecteur Rust `evtx` et `libevtx`, le plus strict), sommes de contrôle comprises ; il s'ouvre aussi dans
l'**Observateur d'événements** de Windows (Action → Ouvrir le journal enregistré).

## 2. Scénario Windows (09:00 – 09:30, `WIN-SRV01.lab.test`)

| Heure | Événements | Rôle |
|---|---|---|
| toutes les 5 min | 4624, LogonType 5, `SYSTEM` | bruit normal (services) |
| 09:02:55 – 09:12 | 4625 puis 4624 et 4634 de `ahmed` depuis 10.0.0.20, LogonType 10 | admin légitime (faute de frappe) |
| 09:20:00 – 09:20:48 | 25 × 4625 depuis 10.0.0.66, LogonType 10, poste `KALI` | **force brute RDP** (T1110) |

## 3. Détection : règle `rules/bruteforce_rdp.yaml` (BF-002)

≥ 10 échecs RDP (4625, LogonType 10) d'une même IP en 60 s → alerte **haute**,
T1110 ; si une ouverture de session RDP réussie suit dans les 5 min → **critique**,
T1078 et T1021.001 (Remote Services : RDP).

Remarque : si le serveur impose l'authentification au niveau du réseau (NLA), les
échecs RDP apparaissent avec le LogonType 3 ; il suffit alors d'adapter le filtre
de la règle, sans toucher au code.

## 4. Commandes

```powershell
python data/generate_data.py
python -m pyhunter.ingestion --evtx data/security.evtx
python -m pyhunter --pcap data/attack.pcap --authlog data/auth.log --evtx data/security.evtx --ouvrir
python -m pytest
```

## 5. Deux défauts trouvés grâce à l'Observateur d'événements

1. **Ordre des champs** : voir plus haut (message mal rempli).
2. **Fin de fragment manquante** : chaque enregistrement doit se terminer par le
   jeton `0x00` après les valeurs. Sans lui, un enregistrement sur cinq (ceux du
   compte `svc_sql`, dont la longueur ne laissait aucun octet de bourrage) était
   illisible et Windows refusait d'ouvrir tout le journal (erreur 13). Le test
   `test_lecteur_strict_libevtx` vérifie désormais toutes les tailles d'enregistrement.
