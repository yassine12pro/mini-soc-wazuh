# Fiche réflexe — Réponse à incident (mini-SOC)

## Objectif
Procédure courte et actionnable à suivre dès qu'une alerte Wazuh de niveau significatif est levée sur un agent du périmètre surveillé. Organisée en 4 phases classiques : **Détecter → Contenir → Éradiquer → Restaurer**, avec les commandes et repères concrets observés pendant les scénarios 1 à 4 de ce projet.

---

## Phase 1 — Détecter

**Objectif** : confirmer qu'il s'agit d'un incident réel, qualifier sa gravité, identifier la source et la portée.

### Où regarder
1. Dashboard Wazuh > **Threat Hunting** : filtrer sur `agent.name` et la période concernée.
2. Noter systématiquement : **ID de règle**, **niveau**, **IP source**, **utilisateur impliqué**, **heure exacte**.
3. Croiser avec `/var/ossec/logs/ossec.log` et `/var/ossec/logs/alerts/alerts.json` sur le manager si besoin de détail brut.

### Repères par type d'incident (d'après vos scénarios)

| Symptôme observé | Règles Wazuh typiques | Scénario de référence |
|---|---|---|
| Rafale d'échecs d'authentification SSH sur une courte période | 5503 (PAM login failed), 5760 (sshd auth failed) | Scénario 1 — force brute |
| Connexion SSH réussie juste après plusieurs échecs | 5715 (auth success) suivi de 5501 (session opened) | Scénario 1 |
| Tentative `sudo` refusée ou `su root` échouée | 5405/5406 (sudo), 5301 (su), 5503 (PAM) | Scénario 3 — élévation de privilèges |
| Modification d'un fichier sensible (`/etc/passwd`, `/etc/shadow`, `sshd_config`) | 550 (FIM/syscheck, niveau 7) | Scénario 4 — intégrité de fichiers |
| Trafic réseau suspect (scan de ports) **sans alerte** dans Wazuh | — (aucune détection native, limite connue) | Scénario 2 — vérifier manuellement `last`, `who`, connexions actives (`ss -tnp`) si doute |

### Qualification de gravité (à adapter au contexte réel)

| Niveau | Critère | Exemple |
|---|---|---|
| **Faible** | Alerte isolée, pas de compromission confirmée | Un échec SSH unique |
| **Moyen** | Plusieurs alertes corrélées, pas encore de preuve d'accès | Rafale d'échecs SSH sans connexion réussie |
| **Élevé** | Compromission confirmée (connexion réussie, fichier modifié, compte créé) | Scénarios 1 et 4 tels que joués dans ce projet |

---

## Phase 2 — Contenir

**Objectif** : empêcher la progression de l'attaque sans détruire les preuves.

### Actions immédiates

1. **Isoler la source** si elle est externe au labo :
   ```bash
   sudo ufw deny from <IP_source>
   # ou, via Active Response Wazuh (si configurée sur une règle de corrélation à seuil) :
   # le blocage firewall-drop s'applique automatiquement
   ```
2. **Suspendre le compte compromis** sans le supprimer (préserver les preuves) :
   ```bash
   sudo passwd -l testuser        # verrouille le mot de passe
   sudo usermod -s /usr/sbin/nologin testuser   # empêche toute nouvelle connexion
   ```
3. **Terminer les sessions actives** du compte suspect :
   ```bash
   who                             # lister les sessions
   sudo pkill -KILL -u testuser    # terminer ses process
   ```
4. **Snapshot immédiat** de la VM avant toute action destructive, pour garder une preuve de l'état compromis (utile pour l'analyse post-incident et la soutenance).

### Point d'attention observé dans ce projet
Au scénario 1, l'Active Response (`firewall-drop`) s'est déclenchée **après** la compromission du compte car la règle configurée (5760, échec unitaire) ne correspondait pas à une règle de corrélation à seuil. La containment automatique doit donc toujours être doublée d'une vérification manuelle immédiate — ne jamais supposer que le blocage automatique a suffi.

---

## Phase 3 — Éradiquer

**Objectif** : supprimer la cause racine et toute trace laissée par l'attaquant.

### Actions typiques

1. **Supprimer les comptes ou artefacts créés par l'attaquant** :
   ```bash
   awk -F: '$3 == 0 {print $1}' /etc/passwd   # vérifier qu'aucun compte UID 0 superflu ne subsiste
   sudo userdel -f -r <compte_malveillant>
   ```
   *(Cas réel rencontré dans ce projet au scénario 4 : compte `attacker` UID 0 à supprimer avec `-f` à cause d'un conflit avec le PID 1.)*

2. **Restaurer la configuration altérée** à sa valeur sécurisée :
   ```bash
   sudo cp /etc/ssh/sshd_config.bak /etc/ssh/sshd_config   # si une sauvegarde existe
   # sinon, repasser manuellement les paramètres modifiés, ex. :
   sudo sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
   sudo systemctl restart sshd
   ```

3. **Changer tous les secrets potentiellement exposés** :
   ```bash
   sudo passwd testuser   # nouveau mot de passe fort
   ```

4. **Vérifier l'absence de persistance** laissée par l'attaquant (cron, clés SSH ajoutées, binaires modifiés) :
   ```bash
   crontab -l -u testuser
   cat /home/testuser/.ssh/authorized_keys 2>/dev/null
   sudo find / -xdev -mtime -1 -type f 2>/dev/null   # fichiers modifiés dans les dernières 24h
   ```

5. **Combler l'écart de sécurité exploité**, en lien avec la conformité CIS déjà menée dans ce projet (ex. activer `pam_faillock` après un incident de force brute, cf. `conformite/04-cis-compliance.md`).

---

## Phase 4 — Restaurer

**Objectif** : remettre le système en service normal en confirmant qu'il est sain.

### Actions

1. **Réactiver le compte légitime** (si suspendu à tort ou une fois assaini) :
   ```bash
   sudo passwd -u testuser
   sudo usermod -s /bin/bash testuser
   ```
2. **Relancer les services** et vérifier leur état :
   ```bash
   sudo systemctl status sshd wazuh-agent
   ```
3. **Vérifier la remontée des logs** dans le dashboard Wazuh (agent **Active**, événements récents visibles).
4. **Relancer un scan SCA/CIS** pour confirmer qu'aucune régression de configuration n'a eu lieu :
   ```bash
   sudo /var/ossec/bin/wazuh-control restart
   ```
5. **Surveillance renforcée temporaire** : observer l'agent de plus près pendant 24 à 48h après restauration, pour détecter une éventuelle récidive ou persistance non détectée en phase d'éradication.

---

## Synthèse — Checklist rapide à imprimer

| Phase | Actions clés | Ne pas oublier |
|---|---|---|
| **Détecter** | Identifier règle, niveau, IP, compte, heure | Ne pas sous-estimer l'absence d'alerte (scénario 2) |
| **Contenir** | Bloquer IP, verrouiller compte, snapshot | Ne pas supprimer de preuves avant la snapshot |
| **Éradiquer** | Supprimer artefacts, restaurer config, changer secrets | Vérifier l'absence de persistance (cron, clés SSH) |
| **Restaurer** | Réactiver compte, relancer services, re-scanner CIS | Surveillance renforcée post-incident |

## Post-mortem (à faire après chaque incident réel ou simulé)
- Chronologie complète de l'incident (horodatage précis de chaque étape)
- Cause racine identifiée
- Actions correctives mises en œuvre (lien direct avec les corrections CIS déjà appliquées dans ce projet)
- Ce qui a bien fonctionné / ce qui a manqué (ex. absence de détection réseau native, cf. scénario 2)

## Mapping ISO 27001 (annexe A)
- A.5.24 — Planification et préparation de la gestion des incidents
- A.5.25 — Évaluation et décision relatives aux événements de sécurité de l'information
- A.5.26 — Réponse aux incidents de sécurité de l'information
- A.5.27 — Tirer des enseignements des incidents de sécurité de l'information
- A.5.28 — Collecte de preuves
