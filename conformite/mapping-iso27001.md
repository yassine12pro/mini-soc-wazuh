# Correspondance des mesures du mini-SOC avec l'annexe A d'ISO 27001

## Objectif
Faire correspondre chaque mesure technique mise en place dans ce projet (déploiement Wazuh, scénarios d'attaque, remédiation CIS, procédure d'incident) à un ou plusieurs contrôles de l'annexe A d'ISO/IEC 27001:2022. Ce document consolide les mappings déjà esquissés dans `scenarios/` et `conformite/` en une vue d'ensemble unique.

## Tableau de synthèse

| Contrôle annexe A | Intitulé | Mesure mise en place dans ce projet | Preuve / référence |
|---|---|---|---|
| **A.5.7** | Renseignement sur les menaces | Mapping systématique des scénarios sur MITRE ATT&CK (T1110, T1046/T1595, T1068) pour comprendre les techniques réellement utilisées | `scenarios/01` à `04` |
| **A.5.15** | Contrôle d'accès | Restriction des comptes autorisés à utiliser cron/at ; compte `attacker` UID 0 supprimé | `conformite/04-cis-compliance.md` |
| **A.5.24** | Planification et préparation de la gestion des incidents | Rédaction de la fiche réflexe (phases détecter/contenir/éradiquer/restaurer) en amont de tout incident réel | `incident-response/fiche-reflexe-reponse-incident.md` |
| **A.5.25** | Évaluation et décision relatives aux événements de sécurité | Grille de qualification de gravité (faible/moyen/élevé) utilisée pour trier les alertes Wazuh | `incident-response/fiche-reflexe-reponse-incident.md` (phase Détecter) |
| **A.5.26** | Réponse aux incidents de sécurité de l'information | Active Response (`firewall-drop`), verrouillage de comptes, procédure complète de containment/éradication/restauration | Scénario 1, fiche réflexe |
| **A.5.27** | Tirer des enseignements des incidents | Analyse critique de l'Active Response arrivée trop tard (scénario 1) et de l'absence de détection réseau (scénario 2), traduites en axes d'amélioration documentés | `scenarios/01`, `scenarios/02` |
| **A.5.28** | Collecte de preuves | Snapshots systématiques avant/après chaque scénario, captures d'écran et exports CSV horodatés du dashboard | Tous les `scenarios/`, `conformite/exports/` |
| **A.8.5** | Authentification sécurisée | Politique de verrouillage de compte après échecs (`pam_faillock`), suppression des clients non chiffrés (telnet/ftp/ldap) | `conformite/04-cis-compliance.md` |
| **A.8.9** | Gestion de la configuration | Évaluation CIS (Wazuh SCA), correction de 10 écarts sur deux vagues, re-mesure du score (50 % → 55 %) | `conformite/04-cis-compliance.md` |
| **A.8.15** | Journalisation | Collecte centralisée des logs système, SSH, PAM, sudo par l'agent Wazuh ; activation d'`auditd` et d'un journal sudo dédié | Scénarios 1/3, `conformite/04-cis-compliance.md` |
| **A.8.16** | Surveillance des activités | Dashboard Wazuh (Threat Hunting), règles de détection SSH/sudo/su, module FIM (syscheck) en temps réel | Scénarios 1, 3, 4 |
| **A.8.24** | Utilisation de la cryptographie | Authentification SSH par clé recommandée en amélioration ; suppression des protocoles non chiffrés (telnet, FTP, LDAP en clair) | `conformite/04-cis-compliance.md` |

## Limites assumées, à mentionner en conclusion du rapport

Certains contrôles de l'annexe A ne sont **pas couverts** par ce mini-projet, et il est préférable de le dire explicitement plutôt que de laisser croire à une conformité totale :

- **A.8.16 (volet réseau)** : aucune sonde IDS réseau (Suricata/Zeek) n'a été déployée, ce qui explique la non-détection du scan Nmap au scénario 2.
- **A.8.6** (gestion des capacités), **A.8.20** (sécurité des réseaux), **A.5.23** (sécurité du cloud) : hors périmètre d'un labo VM isolé de courte durée.
- **A.5.9** (inventaire des actifs), **A.5.31** (exigences légales) : nécessiteraient un périmètre d'entreprise réel, non applicable à un labo pédagogique de 2-3 semaines.

Documenter ces limites est cohérent avec la démarche globale du projet (cf. scénarios 2 et 4, où les limites techniques ont été assumées plutôt que masquées) et montre une compréhension mature du cadre ISO 27001 plutôt qu'une application mécanique de la checklist.

## Note méthodologique
Les contrôles cités suivent la numérotation ISO/IEC 27001:2022 (93 contrôles répartis en 4 thèmes : organisationnels, personnes, physiques, technologiques). Si votre cours ou votre encadrant utilise la numérotation 2013 (114 contrôles, 14 sections), signalez-le : la correspondance est différente et je peux la refaire avec les bons identifiants.
