# Procédure de réponse à l'incident

Procédure construite à partir du rapport PyHunter du scénario (`output/rapport.html`),
selon les phases du guide de gestion des incidents du NIST (SP 800-61 Rev. 3).

## 1. Synthèse de l'incident

| Élément | Constat (rapport PyHunter) |
|---|---|
| Machine compromise | `srv-web01` (10.0.0.10) |
| Machine attaquée, non compromise | `WIN-SRV01` (10.0.0.30) : 25 échecs RDP, aucun succès |
| Attaquant | 10.0.0.66 |
| Chronologie | 09:05 scan de ports (T1046) → 09:07 force brute SSH (T1110) → **09:08:10 connexion réussie sur `admin` (T1078)** → 09:15 balises DNS vers `lab-c2.test` (T1071.004) → 09:20 force brute RDP sur `WIN-SRV01` (T1110), sans succès |
| Compte compromis | `admin` |
| Gravité | **Critique** : accès obtenu et canal de commande et contrôle actif |

## 2. Confinement (immédiat)

Ordre des actions, de la plus urgente à la moins urgente :

1. **Isoler `srv-web01` du réseau** (VLAN de quarantaine) tout en le laissant
   allumé, pour conserver les preuves en mémoire.
2. **Bloquer 10.0.0.66** sur le pare-feu.
3. **Désactiver le compte `admin`** et fermer ses sessions SSH ouvertes.
4. **Fermer le RDP de `WIN-SRV01` vers le réseau** (port 3389 réservé au poste
   d'administration 10.0.0.20) et vérifier qu'aucun compte visé n'est verrouillé ou utilisé.
5. **Bloquer la résolution de `lab-c2.test`** sur le résolveur DNS interne (10.0.0.1)
   pour couper le canal de commande et contrôle.

## 3. Collecte des preuves

- Conserver la capture réseau et les journaux analysés, ainsi que les rapports
  `output/rapport.json` et `output/rapport.html` (ils contiennent les références
  `pcap#…`, `auth.log#…` et `evtx#…` de chaque preuve).
- Faire une copie de la mémoire et du disque de `srv-web01` avant toute modification.

## 4. Éradication

- Rechercher ce que l'attaquant a laissé après 09:08:10 : clés SSH ajoutées
  (`~/.ssh/authorized_keys`), tâches planifiées (`crontab`), comptes créés,
  services ou binaires modifiés.
- Identifier et supprimer le programme qui envoie les requêtes DNS vers `lab-c2.test`.
- Réinitialiser les mots de passe de tous les comptes visés par les forces brutes
  (`root`, `admin`, `ubuntu` sous Linux ; `Administrateur`, `admin` sous Windows).

## 5. Récupération

- Remettre `srv-web01` en service, idéalement depuis une image saine, sous surveillance renforcée.
- Durcir SSH : authentification par clé uniquement (`PasswordAuthentication no`),
  pas de connexion directe en `root` (`PermitRootLogin no`), limitation des
  tentatives (fail2ban), accès restreint aux IP d'administration.
- Durcir le RDP : authentification au niveau du réseau (NLA), stratégie de
  verrouillage de compte (ex. 5 échecs), accès via une passerelle ou un VPN uniquement.

## 6. Retour d'expérience

- La détection a fonctionné, mais **après** la compromission : ajouter un blocage
  automatique de l'IP dès le déclenchement de BF-001 réduirait le risque.
- Surveiller en continu le DNS sortant (règle DNS-001) et le trafic vers l'extérieur.
- La même IP a attaqué Linux puis Windows : corréler les alertes par IP source
  aide à voir une campagne unique. Ajuster ensuite les seuils des règles au fil des faux positifs et faux négatifs observés.
