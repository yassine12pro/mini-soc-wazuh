# Architecture du mini-SOC

![Architecture du mini-SOC](./architecture-diagram.svg)

## Composants

| VM | Rôle | IP (réseau host-only) | Logiciels installés |
|---|---|---|---|
| **Wazuh Manager** | Détection, corrélation, dashboard | 192.168.56.101 | Wazuh manager + indexer + dashboard (OVA officielle v4.14.11) |
| **Ubuntu 24.04.3** | Serveur cible | 192.168.56.102 | SSH, agent Wazuh, **Suricata (IDS réseau)** |
| **Kali Linux** | Machine attaquante | 192.168.56.103 | Hydra, Nmap, outils d'attaque |

L'ordinateur Windows héberge les trois VMs dans VirtualBox et sert uniquement de point d'accès au dashboard Wazuh via un navigateur (`https://192.168.56.101`).

## Réseaux

Chaque VM dispose de deux interfaces réseau :
- **NAT** : accès Internet pour l'installation des paquets (apt, suricata-update, etc.)
- **Réseau privé hôte (host-only)**, `192.168.56.0/24` : réseau isolé du labo sur lequel se déroulent les scénarios d'attaque, conformément à la règle d'usage du cahier des charges (tests d'attaque uniquement sur réseau isolé)

## Flux de détection

1. **Kali** envoie des attaques (SSH brute force, scan Nmap, élévation de privilèges, modification de fichier) vers **Ubuntu**.
2. Sur **Ubuntu**, deux sources de détection complémentaires :
   - **Agent Wazuh** (HIDS) : lit les journaux système (PAM, sshd, sudo) et surveille l'intégrité des fichiers (module syscheck/FIM).
   - **Suricata** (NIDS, ajout postérieur) : inspecte le trafic réseau brut sur l'interface host-only, écrit ses alertes dans `/var/log/suricata/eve.json`, lu à son tour par l'agent Wazuh comme source de log supplémentaire.
3. L'agent transmet événements et alertes au **Wazuh Manager**, qui les corrèle, applique ses règles de détection et, pour certaines règles (force brute SSH), déclenche une réponse automatique (Active Response `firewall-drop`).
4. Le résultat est consultable depuis le **Wazuh Dashboard**, accessible depuis le navigateur de l'hôte Windows.

## Pourquoi l'ajout de Suricata

Le scénario 2 (scan Nmap) a montré une limite de Wazuh seul : un HIDS basé sur les journaux système ne voit pas un scan de ports qui ne génère aucune trace applicative (cas d'un scan SYN furtif, sans payload). Suricata comble cette lacune en inspectant directement le trafic réseau. Voir le détail de cette amélioration et sa validation dans `scenarios/02-nmap-scan.md` et le script d'installation `scripts/install-suricata-wazuh.sh`.

## Schéma source

Le fichier `architecture-diagram.svg` reprend fidèlement le style et la structure du schéma présenté en soutenance (thème sombre, cartes Attaquant/Cible/Détection reliées par des flèches, bandeau « Réseau Privé hôte », encart « Ordinateur Windows (hôte) »), avec l'ajout d'un badge **Suricata (IDS réseau)** sur la carte Ubuntu et un rappel du décodeur Suricata côté Wazuh Manager.

C'est un SVG natif (texte), donc modifiable directement dans un éditeur de texte ou importable dans un outil vectoriel (Inkscape, draw.io) si vous préférez le retravailler visuellement, et il s'affiche nativement dans l'explorateur de fichiers GitHub.
