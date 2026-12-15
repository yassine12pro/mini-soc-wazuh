# Scénario 3 — Élévation de privilèges

## Objectif
Vérifier la capacité de Wazuh à détecter des tentatives d'élévation de privilèges (`sudo`, `su`) menées depuis un compte compromis.

## Contexte
- **Attaquant** : Kali Linux, connecté en SSH avec le compte `testuser` compromis lors du scénario 1 (On a le pouvoire de connecter a `testuser` après avoir éliminer le bloc de l'active-reponse par les commandes `firewall-drop` dans `/var/ossec/etc/ossec.conf` qui est le fichier de configuration de wazuh manager).
- **Cible** : Ubuntu 24.04.5, agent Wazuh
- **Compte utilisé** : `testuser` (sans droits sudo)

Ce scénario poursuit le fil narratif du scénario 1 : l'attaquant, ayant obtenu les identifiants `testuser` / `azerty123` par force brute, se connecte en SSH puis tente d'étendre ses privilèges.

## Commandes d'attaque

```bash
ssh testuser@192.168.56.102
sudo -l
sudo cat /etc/shadow
su root
```

![Session Kali — tentatives d'élévation de privilèges](../captures/03-kali-privilege-escalation.png)

Résultat côté Kali :
```
testuser@Ubuntu:~$ sudo -l
[sudo] password for testuser:
Sorry, user testuser may not run sudo on Ubuntu.
testuser@Ubuntu:~$ sudo cat /etc/shadow
[sudo] password for testuser:
testuser is not in the sudoers file.
testuser@Ubuntu:~$ su root
Password:
su: Authentication failure
```

## Chronologie observée dans le dashboard (Threat Hunting)

| Heure (30 nov., 00:4...) | Règle | Niveau | Description |
|---|---|---|---|
| 43.7 | 5715 | 3 | sshd: authentication success |
| 43.7 / 43.9 | 5501 | 3 | PAM: Login session opened (×2) |
| 45.6 | 5406 | 5 | Command not allowed |
| 46.1 | 5405 | 5 | Unauthorized user attempted to use sudo |
| 46.4 | 5503 | 5 | PAM: User login failed |
| 46.4 | 5301 | 5 | User missed the password to change UID (user id) |

![Dashboard Wazuh — Threat Hunting](../captures/03-dashboard-events.png)

## Résultats

| Critère | Résultat |
|---|---|
| Connexion SSH avec compte compromis | ✅ Détecté (5715) |
| Tentative `sudo -l` | ✅ Détecté — « Unauthorized user attempted to use sudo » (5405) |
| Tentative `sudo cat /etc/shadow` | ✅ Détecté — « Command not allowed » (5406) |
| Tentative `su root` | ✅ Détecté — « User missed the password to change UID » (5301) + échec PAM (5503) |
| Élévation de privilèges obtenue | ❌ Non — bloquée nativement par la configuration sudoers/PAM, et chaque tentative journalisée |

## Analyse

Contrairement au scénario 1, ce test est un succès net du point de vue de la défense : **chaque tentative d'élévation de privilèges a été à la fois refusée par le système (sudoers, PAM) et journalisée puis détectée par Wazuh**, avec des règles de niveau 5, plus élevé que les échecs SSH simples (niveau 5 aussi mais catégorie distincte « escalade de privilèges »). Le compte `testuser` n'ayant aucun droit sudo, la défense en profondeur a fonctionné : même avec un compte compromis, l'attaquant n'a pas pu progresser latéralement vers les privilèges root.

Ce scénario illustre un principe clé du moindre privilège : la compromission d'un compte standard sans droits d'administration limite fortement l'impact de l'attaque, et Wazuh permet de tracer précisément chaque tentative.

À noter : le dashboard affiche aussi, en parallèle, des événements d'évaluation de conformité CIS (règles 19004, 19010 — SCA summary et vérification `nftables`), ce qui montre que le module SCA tourne déjà en tâche de fond sur l'agent : une bonne transition vers le scénario de conformité.

## Mapping MITRE ATT&CK
- **T1548 — Abuse Elevation Control Mechanism** (sous-technique T1548.003 — Sudo and Sudo Caching)
- **T1078 — Valid Accounts** (le point d'entrée : compte compromis au scénario 1)

## Mapping ISO 27001 (annexe A)
- A.8.2 — Droits d'accès privilégiés (moindre privilège appliqué : `testuser` hors sudoers)
- A.8.16 — Surveillance des activités
- A.5.26 — Réponse aux incidents de sécurité de l'information
