# Conformité CIS — Évaluation, remédiation et re-mesure

## Objectif
Mesurer la conformité de l'agent Ubuntu 24.04.5 au benchmark CIS Ubuntu Linux 24.04 LTS v1.0.0 via le module SCA (Security Configuration Assessment) de Wazuh, corriger les écarts les plus critiques, et re-mesurer l'impact des corrections.

## Contexte
- **Outil** : module SCA de Wazuh (déjà actif en tâche de fond sur l'agent)
- **Politique appliquée** : CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0
- **Nombre total de checks** : 279

## Score initial (avant toute correction)

| Date | Passed | Failed | Not applicable | Score |
|---|---|---|---|---|
| Avant corrections | 124 | 121 | 34 | **50 %** |

![Score CIS avant corrections](./captures/cis-score-avant.png)

Export complet des checks en échec : `exports/checks_avant.csv`

## Vague 1 de corrections — 5 écarts liés aux scénarios d'attaque

Ces écarts ont été choisis en priorité car ils expliquent directement certains résultats observés dans les scénarios 1 à 4.

| ID CIS | Écart | Lien avec les scénarios |
|---|---|---|
| 35673 / 35676 | `pam_faillock` non activé, pas de verrouillage après échecs | Scénario 1 (force brute SSH) : rien ne limitait les tentatives de connexion |
| 35699 | Root n'était pas le seul compte UID 0 | Scénario 4 (FIM) : correspond exactement au compte `attacker` UID 0 créé en démo |
| 35723 / 35724 | `auditd` non installé / non actif | Scénarios 2 et 3 : visibilité limitée sur les commandes exécutées |
| 35624 | Pare-feu `ufw` sans politique « deny » par défaut | Scénario 2 (scan Nmap) : aucune restriction réseau en place |
| 35540 | Pas de mot de passe sur le bootloader GRUB | Complète le scénario 3 (élévation de privilèges) côté accès physique |

### Corrections appliquées

```bash
# pam_faillock (verrouillage de compte après échecs répétés)
sudo tee /usr/share/pam-configs/faillock <<'EOF'
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
    [default=die] pam_faillock.so authfail
EOF

sudo tee /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
    requisite pam_faillock.so preauth
Account-Type: Primary
Account:
    required pam_faillock.so
EOF

sudo pam-auth-update --enable faillock --enable faillock_notify
echo "deny = 5" | sudo tee -a /etc/security/faillock.conf
echo "unlock_time = 600" | sudo tee -a /etc/security/faillock.conf

# Root unique compte UID 0
awk -F: '$3 == 0 {print $1}' /etc/passwd
sudo userdel -f -r attacker

# auditd
sudo apt install auditd audispd-plugins -y
sudo systemctl unmask auditd
sudo systemctl enable --now auditd

# Pare-feu ufw, politique deny par défaut
sudo apt install ufw -y
sudo ufw default deny incoming
sudo ufw default deny outgoing
sudo ufw default deny routed
sudo ufw allow in 22/tcp
sudo ufw allow out 53,80,443/tcp
sudo ufw allow out 1514/tcp     # trafic agent -> manager Wazuh
sudo ufw allow out 1515/tcp     # enrôlement agent Wazuh
sudo ufw enable

# Mot de passe GRUB
grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64
# hash collé dans /etc/grub.d/40_custom (non commité, voir remediation/40_custom_grub)
sudo update-grub
```

### Incident rencontré : agent Wazuh déconnecté

Après activation de la politique `ufw deny outgoing`, l'agent Wazuh est passé en statut **disconnected** dans le dashboard. Cause : les ports 1514 (événements) et 1515 (enrôlement), utilisés par l'agent pour communiquer avec le manager, n'avaient pas été explicitement autorisés en sortie.

**Correction** : ajout des règles `ufw allow out 1514/tcp` et `ufw allow out 1515/tcp`, puis `sudo systemctl restart wazuh-agent`. L'agent est repassé **Active** après reconnexion.

Cet incident illustre concrètement le compromis entre durcissement de la sécurité et continuité de la supervision (critère transversal « sécurité par défaut » du cahier des charges) : chaque changement de configuration réseau doit être testé pour vérifier qu'il ne coupe pas un service légitime.

### Résultat après la vague 1

| Date | Passed | Failed | Not applicable | Score |
|---|---|---|---|---|
| Après vague 1 | 137 | 132 | 10 | **50 %** |

Le score affiché reste à 50 % malgré la correction des 5 écarts (124 → 137 Passed), ce qui s'explique par deux effets combinés :
1. L'installation d'`auditd` a rendu applicables ~24 nouveaux checks liés à la configuration des règles d'audit (`35725` à `35755`), qui étaient auparavant classés « Not applicable » faute du paquet. La plupart de ces nouveaux checks applicables sont en échec, car les règles d'audit détaillées n'ont pas encore été configurées.
2. Sur 279 checks, un gain de 13 « Passed » ne représente qu'environ 1 point de pourcentage, ce qui est absorbé par l'arrondi à l'entier affiché par le dashboard.

**Conclusion méthodologique à retenir pour le rapport** : le nombre absolu de checks « Passed » est un indicateur plus fiable de la progression que le pourcentage affiché, surtout quand une correction (ici `auditd`) change le périmètre des checks applicables.

Vérification ciblée des 5 écarts : 35699, 35723, 35724, 35540 sont passés en **Passed**. 35673 (pam_faillock) et 35624 (ufw deny) restaient en **Failed** après cette première vague — voir correctifs ci-dessous.

### Correctifs complémentaires sur 35673 et 35624

- **35624** : la règle vérifie les trois politiques par défaut (`incoming`, `outgoing` **et** `routed`). Vérification et complément : `sudo ufw default deny routed` puis `sudo ufw reload`.
- **35673** : la règle attend une syntaxe précise dans `/etc/pam.d/common-auth` et `/etc/pam.d/common-account`. Vérifié avec `grep pam_faillock /etc/pam.d/common-auth /etc/pam.d/common-account` et complété manuellement via les profils `pam-configs` ci-dessus (le profil n'était pas préconfiguré nativement sur Ubuntu 24.04).

## Vague 2 de corrections — 5 écarts rapides à fort volume de checks

Faute de temps pour traiter les ~20 nouveaux checks d'audit détaillé révélés par l'installation d'`auditd`, une seconde vague a ciblé des écarts simples à corriger mais couvrant un grand nombre de checks, sans toucher au réseau ni à SSH (pour éviter de reproduire l'incident de déconnexion).

| Écart | Checks couverts | Pourquoi critique |
|---|---|---|
| Clients réseau non chiffrés présents (telnet, ldap, ftp) | 35585, 35586, 35587 | Risque d'identifiants transmis en clair |
| Permissions cron trop ouvertes | 35594, 35595, 35596, 35597, 35598, 35599 | Un fichier cron modifiable par un non-root permet l'exécution de code en root |
| Cron/at non restreints aux utilisateurs autorisés | 35600, 35601 | Planification de tâches non contrôlée |
| Pas de journal dédié aux actions sudo | 35664 | Traçabilité réduite des élévations de privilèges (lien scénario 3) |
| Bannières d'avertissement légales absentes | 35547, 35548 | Exigence de conformité basique, dissuasion |

### Corrections appliquées

```bash
# Clients réseau non chiffrés
sudo apt purge telnet inetutils-telnet ldap-utils ftp tnftp -y

# Permissions cron
sudo chown root:root /etc/crontab
sudo chmod og-rwx /etc/crontab
for d in hourly daily weekly monthly; do
  sudo chown root:root /etc/cron.$d
  sudo chmod og-rwx /etc/cron.$d
done
sudo chown root:root /etc/cron.d
sudo chmod og-rwx /etc/cron.d

# Restriction cron/at
sudo touch /etc/cron.allow
sudo chmod u-x,g-wx,o-rwx /etc/cron.allow
sudo chown root:root /etc/cron.allow
sudo touch /etc/at.allow
sudo chmod u-x,g-wx,o-rwx /etc/at.allow
sudo chown root:root /etc/at.allow

# Log sudo dédié
echo 'Defaults logfile="/var/log/sudo.log"' | sudo tee /etc/sudoers.d/sudo_log
sudo chmod 440 /etc/sudoers.d/sudo_log
sudo visudo -c

# Bannières d'avertissement
echo "Authorized users only. All activity may be monitored and reported." | sudo tee /etc/issue
echo "Authorized users only. All activity may be monitored and reported." | sudo tee /etc/issue.net
```

### Résultat après la vague 2

| Date | Passed | Failed | Not applicable | Score |
|---|---|---|---|---|
| Après vague 2 | 149 | 120 | 10 | **55 %** |

![Score CIS après corrections](./captures/cis-score-apres.png)

Export complet des checks après remédiation : `exports/checks_apres.csv`

## Synthèse avant / après

| Étape | Passed | Failed | Not applicable | Score |
|---|---|---|---|---|
| Avant corrections | 124 | 121 | 34 | 50 % |
| Après vague 1 (5 écarts ciblés) | 137 | 132 | 10 | 50 % |
| Après vague 2 (5 écarts à fort volume) | **149** | **120** | 10 | **55 %** |

**Progression nette : +25 checks Passed, +5 points de score**, malgré l'augmentation du périmètre de checks applicables (34 → 10 « Not applicable ») liée à l'installation d'`auditd`.

## Limites et axes d'amélioration restants

- ~20 checks liés à la configuration fine des règles d'audit (`auditd.rules`) restent en échec (35728 à 35755) : nécessiteraient la rédaction de règles `auditctl` détaillées (surveillance des sudoers, des modifications d'heure, du réseau, etc.), non traitées faute de temps.
- Les checks liés au partitionnement séparé (`/tmp`, `/var`, `/var/log`, `/home` en partitions dédiées) ne sont pas corrigés : ils nécessiteraient un repartitionnement du disque de la VM, jugé disproportionné par rapport au temps imparti du mini-projet.
- AppArmor et AIDE (intégrité de fichiers complémentaire à Wazuh FIM) ne sont pas encore activés.

## Mapping ISO 27001 (annexe A)
- A.8.9 — Gestion de la configuration
- A.8.16 — Surveillance des activités
- A.5.15 — Contrôle d'accès
- A.8.24 — Utilisation de la cryptographie (suppression des clients non chiffrés)
- A.5.26 — Réponse aux incidents de sécurité de l'information
