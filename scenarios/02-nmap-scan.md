# Scénario 2 — Scan de vulnérabilités (Nmap)

## Objectif
Vérifier la capacité de Wazuh à détecter un scan de ports et de services depuis la machine attaquante, et évaluer les limites de la détection basée uniquement sur les journaux système (sans IDS réseau).

## Contexte
- **Attaquant** : Kali Linux (`192.168.56.103`)
- **Cible** : Ubuntu 24.04.5, agent Wazuh (`192.168.56.102`)
- **Outil** : Nmap

## Commandes d'attaque

```bash
nmap -sS 192.168.56.102                      # scan SYN (furtif)
nmap -sV -p- 192.168.56.102                  # détection de versions, tous les ports
nmap -A -T4 192.168.56.102                   # scan agressif (OS, versions, scripts)
```

![Exécution des scans Nmap depuis Kali](./captures/02-scan_nmap1.png)

![Exécution des scans Nmap depuis Kali](./captures/02-scan_nmap2.png)

![Exécution des scans Nmap depuis Kali](./captures/02-scan_nmap3.png)

## Résultat dans le dashboard Wazuh

Aucun événement correspondant aux scans n'est apparu dans **Threat Hunting** pour l'agent `ubuntu-24.04.5`, quelle que soit la variante de scan utilisée (`-sS`, `-sV -p-`, `-A -T4`).

| Critère | Résultat |
|---|---|
| Détection du scan SYN (`-sS`) | ❌ Non détecté |
| Détection du scan de versions / tous les ports (`-sV -p-`) | ❌ Non détecté |
| Détection du scan agressif (`-A -T4`) | ❌ Non détecté |
| Corrélation / alerte générée | Aucune |

## Analyse

Ce résultat négatif est en soi une observation importante pour l'évaluation du mini-SOC. Il s'explique par l'architecture de Wazuh dans sa configuration par défaut :

- Wazuh est un **HIDS/XDR basé sur l'hôte** : il analyse les journaux système, l'intégrité des fichiers et le comportement du système d'exploitation de la machine surveillée, mais **n'inspecte pas nativement le trafic réseau brut**.
- Un scan Nmap, en particulier un scan `-sS` (SYN, dit « furtif »), ne complète jamais la poignée de main TCP et ne laisse donc **aucune trace au niveau applicatif** (pas de tentative de connexion SSH, pas d'authentification) : il n'y a rien dans les journaux que l'agent collecte.
- Même les scans plus complets (`-sV -p-`, `-A`) n'ouvrent de session applicative que sur les ports avec un service qui répond complètement (ici, aucun service applicatif testé n'a généré de tentative d'authentification), donc aucun journal exploitable par les règles Wazuh existantes n'a été produit.

**Conclusion : l'absence d'alerte ne signifie pas que l'attaque a échoué, mais que l'outil de détection déployé n'a pas la visibilité nécessaire pour ce type d'attaque.** C'est une limite réelle et attendue d'un déploiement Wazuh seul, sans brique IDS réseau.

## Limite identifiée et piste d'amélioration

Pour détecter ce type de reconnaissance réseau, il faudrait une sonde IDS/NIDS analysant le trafic au niveau du réseau plutôt que les seuls journaux de l'hôte :

- **Wazuh + Suricata** (ou Zeek) : Suricata inspecte le trafic réseau en temps réel, détecte les signatures de scan de ports (règles ET OPEN / Emerging Threats incluent des signatures de reconnaissance Nmap) et transmet ses alertes à Wazuh via `ossec.conf` (décodeur `suricata`). C'est l'amélioration recommandée en priorité.
- Alternative plus légère : `psad` (Port Scan Attack Detector), qui analyse les logs du pare-feu (iptables/ufw) pour repérer des motifs de scan, et dont la sortie peut être collectée par Wazuh comme log applicatif.

Cette limite n'a pas été corrigée dans le temps imparti du projet (faute de temps pour déployer Suricata) et est documentée ici comme axe d'amélioration explicite, conformément à la démarche attendue (rapport des scénarios : détecté / non détecté / bloqué).

## Mapping MITRE ATT&CK
- **T1046 — Network Service Discovery**
- **T1595 — Active Scanning** (sous-technique T1595.001 — Scanning IP Blocks / T1595.002 — Vulnerability Scanning pour `-sV`)

## Mapping ISO 27001 (annexe A)
- A.8.16 — Surveillance des activités (limite constatée : couverture incomplète du périmètre réseau)
- A.8.9 — Gestion de la configuration (visibilité réseau à renforcer)
- A.5.7 — Renseignement sur les menaces (justifie l'ajout d'un IDS réseau en évolution future)


## Mise à jour — Détection via Suricata (IDS réseau complémentaire)

### Correctif apporté
Installation de Suricata sur l'agent Ubuntu, intégré à Wazuh via lecture de `/var/log/suricata/eve.json`.
Les règles par défaut (ET/Emerging Threats) ne détectant pas un scan SYN furtif (absence de payload),
une règle locale à seuil a été ajoutée :

​```
alert tcp any any -> $HOME_NET any (msg:"LOCAL Possible Port Scan (SYN flood from single source)";
flags:S; threshold:type threshold, track by_src, count 20, seconds 10;
classtype:attempted-recon; sid:9000001; rev:1;)
​```

### Résultat après correctif
| Critère | Avant (Wazuh seul) | Après (Wazuh + Suricata) |
|---|---|---|
| Détection du scan SYN | ❌ Non détecté | ✅ Détecté (règle locale 9000001) |
| Visibilité réseau | Aucune (HIDS seul) | Inspection du trafic réseau en temps réel |

#### Wazuh dashboard affiche les alertes detecté par suricata :
![Wazuh dashboard affiche les alertes detecté par suricata](./captures/02-suricata_alerts_in_wazuh_dashboard.png)


### Enseignement
Un IDS réseau ne suffit pas "out of the box" face à un scan furtif sans payload : les règles de
signatures standard (contenu applicatif) ne s'appliquent pas aux simples paquets SYN. Une règle à
seuil (comptage de SYN par source sur une fenêtre de temps) a été nécessaire pour combler cette limite.