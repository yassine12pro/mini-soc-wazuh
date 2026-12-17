# Mini-SOC — Centre de détection d'intrusion et conformité

### Binôme : Yassine BELKHIRIA , Arafet BEN TEKAYA

Projet du module **Administration des serveurs dédiée aux applications distribuées** (Mastère CCDAD, ISET Sousse — Pr Noureddine Grassa).

Déploiement d'un mini-SOC avec **Wazuh** (SIEM/XDR) et **Suricata** (IDS réseau), capable de détecter, corréler et répondre à des scénarios d'attaque réels (force brute SSH, scan réseau, élévation de privilèges, atteinte à l'intégrité de fichiers), puis évaluation et amélioration de la conformité **CIS Benchmark**, avec procédure de réponse à incident et correspondance **ISO 27001**.

## Sommaire

- [Architecture](#architecture)
- [Prérequis](#prérequis)
- [Reproduction de l'infrastructure](#reproduction-de-linfrastructure)
- [Scénarios d'attaque](#scénarios-dattaque)
- [Conformité CIS](#conformité-cis)
- [Réponse à incident](#réponse-à-incident)
- [Structure du dépôt](#structure-du-dépôt)
- [Limites connues](#limites-connues)
- [Sécurité du dépôt](#sécurité-du-dépôt)

## Architecture

Voir [`architecture/README.md`](./architecture/README.md) et le schéma [`architecture/architecture-diagram.svg`](./architecture/architecture-diagram.svg).

Résumé : trois VMs sur un réseau privé hôte isolé (`192.168.56.0/24`), hébergées sous VirtualBox sur un hôte Windows :

| VM | Rôle | IP (host-only) |
|---|---|---|
| Wazuh Manager | Détection, corrélation, dashboard | 192.168.56.101 |
| Ubuntu 24.04.5 | Serveur cible (SSH, agent Wazuh, Suricata) | 192.168.56.102 |
| Kali Linux | Machine attaquante (Hydra, Nmap) | 192.168.56.103 |

## Prérequis

- VirtualBox (ou tout hyperviseur équivalent : Proxmox, VMware)
- Une image Kali Linux
- L'<a class="reference external" href="https://packages.wazuh.com/production/5.x/vm/wazuh-5.0.0.ova" target="_blank" rel="noreferrer noopener">OVA officielle Wazuh</a> (version utilisée dans ce dépôt : **4.14.11**)
- Une image Ubuntu 24.04 (serveur ou desktop)
- Au moins 16 Go de RAM disponibles sur l'hôte (8 Go Wazuh + 4 Go Ubuntu + 4 Go Kali)
- Accès réseau pour les téléchargements de paquets (carte NAT sur chaque VM)

## Reproduction de l'infrastructure

### 1. Réseau

Dans VirtualBox, créer un réseau privé hôte (**Outils > Réseau**, plage `192.168.56.0/24` si elle n'existe pas déjà).

Pour chaque VM, configurer deux cartes réseau :
- **Carte 1 : NAT** (accès Internet pour l'installation des paquets)
- **Carte 2 : Réseau privé hôte** (réseau isolé du labo)

### 2. VM Wazuh Manager

1. Télécharger l'<a class="reference external" href="https://packages.wazuh.com/production/5.x/vm/wazuh-5.0.0.ova" target="_blank" rel="noreferrer noopener">OVA officielle Wazuh</a> ([Documentation](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html)) et l'importer : **Fichier > Importer un appareil**.
2. Ressources recommandées : 8 Go RAM, 2 vCPU, 50 Go disque (dynamique).
3. Configurer l'IP statique `192.168.56.101` sur l'interface host-only.
4. Changer les identifiants par défaut dès la première connexion (voir la documentation Wazuh).
5. Vérifier l'accès au dashboard depuis le navigateur de l'hôte : `https://192.168.56.101`.

### 3. VM Ubuntu 24.04 (cible)

```bash
# Installer SSH
sudo apt update
sudo apt install openssh-server -y
```

Déployer l'agent Wazuh depuis le dashboard : **Agents > Deploy new agent**, package **DEB amd64**, server address = `192.168.56.101`. Exécuter les commandes générées par l'assistant (dépendantes de la version exacte du manager).

```bash
sudo systemctl enable --now wazuh-agent
sudo systemctl status wazuh-agent   # doit afficher "active (running)"
```

Installer et intégrer **Suricata** (IDS réseau, amélioration détaillée dans `scenarios/02-nmap-scan.md`) :

```bash
sudo ./scripts/install-suricata-wazuh.sh
```

### 4. VM Kali Linux

Aucune installation particulière : Kali embarque déjà Hydra et Nmap. Configurer uniquement l'IP statique `192.168.56.103` sur l'interface host-only.

### 5. Vérification de bout en bout

```bash
# Depuis Kali
ping 192.168.56.101   # Wazuh Manager
ping 192.168.56.102   # Ubuntu cible
```

Dans le dashboard Wazuh (**Endpoints**), l'agent `ubuntu-24.04.3` doit apparaître avec le statut **Active**.

## Scénarios d'attaque

Chaque scénario est documenté dans `scenarios/`, avec commandes exactes, captures, règles Wazuh déclenchées, et résultat (**détecté / non détecté / bloqué**) :

| Scénario | Fichier | Résultat |
|---|---|---|
| Force brute SSH (Hydra) | [`scenarios/01-bruteforce-ssh.md`](./scenarios/01-bruteforce-ssh.md) | Détecté ; Active Response arrivée après compromission (limite documentée et corrigée en conformité CIS) |
| Scan réseau (Nmap) | [`scenarios/02-nmap-scan.md`](./scenarios/02-nmap-scan.md) | Non détecté par Wazuh seul (HIDS) ; détecté après ajout de Suricata (NIDS) |
| Élévation de privilèges | [`scenarios/03-privilege-escalation.md`](./scenarios/03-privilege-escalation.md) | Détecté |
| Intégrité de fichiers (FIM) | [`scenarios/04-file-integrity.md`](./scenarios/04-file-integrity.md) | Détecté |

Pour rejouer un scénario, reprendre les commandes exactes indiquées dans le fichier correspondant, depuis la VM Kali vers la VM Ubuntu.

## Conformité CIS

Évaluation via le module **SCA (Security Configuration Assessment)** de Wazuh, politique CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0. Détail complet, corrections appliquées et re-mesure dans [`conformite/cis-compliance.md`](./conformite/cis-compliance.md).

| Étape | Passed | Failed | Score |
|---|---|---|---|
| Avant corrections | 124 / 279 | 121 | 50 % |
| Après corrections (2 vagues) | 149 / 279 | 120 | 55 % |

Fichiers associés : exports CSV avant/après (`conformite/exports/`), captures du dashboard (`conformite/captures/`), configurations de remédiation (`conformite/remediation/`).

## Réponse à incident

Fiche réflexe en 4 phases (**détecter, contenir, éradiquer, restaurer**), construite à partir des observations réelles des scénarios ci-dessus : [`incident-response/fiche-reflexe-reponse-incident.md`](./incident-response/fiche-reflexe-reponse-incident.md).

Correspondance avec les contrôles de l'annexe A d'ISO/IEC 27001:2022 : [`conformite/mapping-iso27001.md`](./conformite/mapping-iso27001.md).

## Structure du dépôt

```
mini-soc-wazuh/
├── architecture/
│   ├── architecture-diagram.svg
│   └── README.md
├── scenarios/
│   ├── captures/
│   ├── 01-bruteforce-ssh.md
│   ├── 02-nmap-scan.md
│   ├── 03-privilege-escalation.md
│   └── 04-file-integrity.md
├── conformite/
│   ├── cis-compliance.md
│   ├── mapping-iso27001.md
│   ├── exports/
│   ├── captures/
│   └── remediation/
├── incident-response/
│   └── fiche-reflexe-reponse-incident.md
├── scripts/
│   └── install-suricata-wazuh.sh
├── docs/
│   ├── presentation-mini-soc.pptx
│   └── rapport-mini-soc.docx
└── README.md
```

## Limites connues

- Pas de détection réseau native sans Suricata (corrigé, voir `scenarios/02-nmap-scan.md`).
- ~20 checks CIS liés aux règles d'audit détaillées (`auditd.rules`) restent non corrigés faute de temps.
- Le partitionnement séparé (`/tmp`, `/var`, `/home`) n'a pas été mis en place (hors périmètre d'un labo de 2-3 semaines).
- Certains contrôles ISO 27001 (gestion des capacités, sécurité physique, inventaire des actifs) sont hors périmètre d'un environnement de labo isolé — voir `conformite/mapping-iso27001.md`.

## Sécurité du dépôt

Conformément au cahier des charges, **aucun secret** (mot de passe, clé, jeton, hash GRUB) n'est commité en clair :
- Le hash PBKDF2 du mot de passe GRUB est remplacé par un placeholder dans `conformite/remediation/40_custom_grub`.
- Les identifiants Wazuh, SSH ou des comptes de test ne figurent dans aucun fichier du dépôt.
