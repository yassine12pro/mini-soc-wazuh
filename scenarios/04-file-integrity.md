# Scénario 4 — Modification de fichiers sensibles (File Integrity Monitoring)

## Objectif
Vérifier la capacité du module `syscheck` de Wazuh à détecter en temps réel la modification de fichiers systèmes sensibles, simulant un attaquant ayant déjà obtenu les privilèges root.

## Contexte
- **Cible** : Ubuntu 24.04.5, agent Wazuh (`192.168.56.102`)
- **Compte utilisé** : compte admin local (`arafet`), simulant un attaquant ayant déjà élevé ses privilèges par un autre moyen (le compte `testuser` du scénario 3 n'ayant pas sudo)
- **Configuration préalable** : ajout de `/etc/shadow` et `/etc/ssh/sshd_config` à la surveillance `syscheck` en mode temps réel (`realtime="yes"`), confirmé dans les logs de l'agent :
  ```
  2026/11/30 03:27:55 wazuh-syscheckd: INFO: (6016): Directory set for real time monitoring: '/etc/shadow'.
  2026/11/30 03:27:55 wazuh-syscheckd: INFO: (6016): Directory set for real time monitoring: '/etc/ssh/sshd_config'.
  ```

![Configuration et redémarrage de l'agent](../captures/04-agent-config.png)

## Commandes d'attaque

```bash
sudo cat /etc/passwd >> /tmp/dump_passwd.txt
echo "attacker:x:0:0::/root:/bin/bash" | sudo tee -a /etc/passwd
sudo sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
```

Ces trois actions simulent un scénario de post-exploitation typique : exfiltration du fichier des comptes, création d'un compte caché avec UID 0 (donc privilèges root) dans `/etc/passwd`, et affaiblissement de la configuration SSH pour permettre une reconnexion future en root.

![Commandes exécutées sur l'Ubuntu](../captures/04-file-modification.png)

## Chronologie observée dans le dashboard (Threat Hunting)

| Heure (30 nov., 04:3...) | Règle | Niveau | Description |
|---|---|---|---|
| 34:19 | 5402 | 3 | Successful sudo to ROOT executed |
| 34:19 | 5501 | 3 | PAM: Login session opened |
| 34:19 | 5502 | 3 | PAM: Login session closed |
| 34:35.9 | **550** | **7** | **Integrity checksum changed** |
| 34:38.0 | 5402 | 3 | Successful sudo to ROOT executed |
| 34:38.1 | 5502 | 3 | PAM: Login session closed |
| 34:57.9 | **550** | **7** | **Integrity checksum changed** |
| 34:59.7 | 5402 | 3 | Successful sudo to ROOT executed |
| 34:59.7 | 5501/5502 | 3 | PAM: Login session opened/closed |

![Dashboard Wazuh — Threat Hunting](../captures/04-dashboard-events.png)

### Détail d'un événement d'intégrité (règle 550)

En ouvrant le détail d'une des alertes « Integrity checksum changed » :

```
decoder.name   : syscheck_integrity_changed
full_log       : File '/etc/ssh/sshd_config' modified
                 Mode: realtime
                 Changed attributes: size,inode,mtime,md5,sha1,sha256
                 Size changed from '3517' to '3502'
                 Old modification time was: '1756216157', now it is '1796009757'
                 Old inode was: '396199', now it is '393592'
rule.description : Integrity checksum changed.
rule.gdpr      : II_5.1.f
```

![Détail de l'événement d'intégrité (règle 550)](../captures/04-event550-detailed.png)

## Résultats

| Fichier modifié | Détection | Règle | Niveau |
|---|---|---|---|
| `/etc/passwd` (ajout compte `attacker` UID 0) | ✅ Détecté | 550 | 7 |
| `/etc/ssh/sshd_config` (`PermitRootLogin yes`) | ✅ Détecté | 550 | 7 |
| Hashes avant/après (MD5, SHA1, SHA256) | ✅ Fournis par l'alerte | — | — |

Le FIM en temps réel a détecté chaque modification en quelques secondes, avec le chemin exact du fichier, les attributs changés (taille, inode, date de modification, trois empreintes cryptographiques) et une correspondance directe avec un contrôle RGPD (`II_5.1.f`), montrée nativement par Wazuh.

## Analyse

Ce scénario confirme que, même si un attaquant parvient à obtenir les privilèges root (hypothèse volontairement placée en amont de ce test, puisque `testuser` seul n'y est pas parvenu au scénario 3), **ses actions de post-exploitation restent visibles** : la création d'un compte root caché dans `/etc/passwd` et l'affaiblissement de `sshd_config` sont deux techniques classiques de maintien d'accès (persistence), et toutes deux ont laissé une trace immédiate et exploitable.

Ce résultat contraste avec le scénario 2 (scan réseau non détecté) : il montre que Wazuh, bien qu'aveugle au trafic réseau brut, est en revanche très efficace pour surveiller l'intégrité du système de fichiers local, ce qui est cohérent avec sa nature de HIDS.

## Mapping MITRE ATT&CK
- **T1098 — Account Manipulation** (ajout du compte `attacker` dans `/etc/passwd`)
- **T1136 — Create Account** (sous-technique T1136.001 — Local Account)
- **T1556 — Modify Authentication Process** (modification de `sshd_config` pour autoriser la connexion root)

## Mapping ISO 27001 (annexe A)
- A.8.16 — Surveillance des activités
- A.8.9 — Gestion de la configuration (détection d'une dérive de configuration SSH)
- A.5.17 — Informations d'authentification (compte non autorisé créé)
- A.8.32 — Gestion des changements (changement non approuvé détecté)
