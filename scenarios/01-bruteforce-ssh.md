# Scénario 1 — Force brute SSH

## Objectif
Vérifier la capacité de Wazuh à détecter une attaque par force brute sur le service SSH de l'agent `ubuntu-24.04.5`, et évaluer l'efficacité de la réponse automatique (Active Response `firewall-drop`).

## Contexte
- **Attaquant** : Kali Linux (`192.168.56.103`)
- **Cible** : Ubuntu 24.04.5, agent Wazuh (`192.168.56.102`)
- **Compte de test** : `testuser`
- **Outil** : Hydra v9.7
- **Active Response configurée** : `firewall-drop` sur la règle `5715` (timeout 180s)

## Commande d'attaque

```bash
printf "123456\npassword\nadmin\nqwerty\nazerty123\nletmein\n" > pass.txt
hydra -l testuser -P pass.txt -t 4 ssh://192.168.56.102
```

Résultat Hydra :

```
[22][ssh] host: 192.168.56.102   login: testuser   password: azerty123
1 of 1 target successfully completed, 1 valid password found
```

![Résultat Hydra](..\captures\01-force_brute_ssh_attack_from_kali.png)

## Chronologie observée dans le dashboard (Threat Hunting)

| Heure (10:45:...) | Règle | Niveau | Description |
|---|---|---|---|
| 03.5 | 5503 | 5 | PAM: User login failed (×4) |
| 07.5 | 5760 | 5 | sshd: authentication failed (×4) |
| 07.5 | 5715 | 3 | sshd: authentication success |
| 07.535 | 5501 | 3 | PAM: Login session opened |
| 07.544 | 5501 | 3 | PAM: Login session opened |
| 07.593 | 651 | 3 | Host Blocked by firewall-drop Active Response |
| 09.9 | 5760 | 5 | sshd: authentication failed |
| 09.9 | 5502 | 3 | PAM: Login session closed |

![Dashboard Wazuh — Threat Hunting](..\captures\01-force_brute_ssh_dashboar_detection.png)

## Résultats

| Critère | Résultat |
|---|---|
| Détection des échecs d'authentification | ✅ Détecté (règles 5503, 5760) |
| Détection d'une règle de corrélation « brute force » dédiée | ⚠️ Non observée (seulement des échecs unitaires) |
| Réponse automatique (Active Response) | ⚠️ Déclenchée, mais **après** la compromission du compte |
| Compte compromis | Oui — `testuser` / `azerty123`, trouvé en ~5 secondes |

## Analyse

L'attaque a réussi avant que le blocage automatique ne s'applique : Hydra a trouvé le mot de passe valide (`azerty123`) en moins de 6 secondes, alors que l'Active Response était configurée sur la règle d'échec unitaire `5760` et non sur une règle de corrélation à seuil (plusieurs échecs sur une fenêtre de temps). Le compte a donc été compromis avant que suffisamment d'échecs ne déclenchent le blocage, et le délai de traitement de Wazuh (décision + exécution du script sur l'agent) a ajouté un retard supplémentaire.

Ce cas illustre une limite réelle de la détection réactive face à un dictionnaire court contenant le bon mot de passe : la vitesse de l'attaque peut dépasser la vitesse de réaction du système.

## Pistes d'amélioration (ch. 5 du rapport)

1. **Reconfigurer l'Active Response sur une règle de corrélation à seuil** (fréquence/timeframe) plutôt que sur l'échec unitaire 5760, pour bloquer après N échecs sur une fenêtre de temps et non après chaque échec isolé.
2. **Durcir SSH en complément** : `MaxAuthTries`, `LoginGraceTime` dans `sshd_config`, et/ou `fail2ban` pour ralentir l'attaquant avant que l'Active Response n'ait le temps d'agir.
3. **Politique de mot de passe** : un mot de passe de test aussi faible (`azerty123`) est trouvé par n'importe quel dictionnaire standard — à relier à la partie conformité CIS (politique de mots de passe).

## Mapping MITRE ATT&CK
- **T1110 — Brute Force** (sous-technique T1110.001 — Password Guessing)

## Mapping ISO 27001 (annexe A)
- A.8.5 — Authentification sécurisée
- A.8.16 — Surveillance des activités
- A.5.26 — Réponse aux incidents de sécurité de l'information
