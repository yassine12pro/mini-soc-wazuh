#!/usr/bin/env bash
#
# install-suricata-wazuh.sh
#
# Installe Suricata sur l'agent Ubuntu (victime) du mini-SOC et l'intègre
# à l'agent Wazuh, pour détecter les scans réseau (ex. scénario 2 : Nmap)
# que Wazuh seul (HIDS) ne voit pas.
#
# A exécuter sur la VM Ubuntu (victime), PAS sur le manager Wazuh.
# Nécessite sudo. Idempotent : peut être relancé sans tout casser.
#
# Usage : sudo chmod +x install-suricata-wazuh.sh
#         sudo ./install-suricata-wazuh.sh [interface_reseau]
# For example : sudo ./install-suricata-wazuh.sh enp0s8

#   Si l'interface n'est pas précisée, le script tente de la détecter
#   automatiquement (interface avec une IP en 192.168.56.0/24).

set -euo pipefail

SURICATA_YAML="/etc/suricata/suricata.yaml"
OSSEC_CONF="/var/ossec/etc/ossec.conf"
RULES_DIR="/var/lib/suricata/rules"
LOCAL_RULES="${RULES_DIR}/local.rules"
SID=9000001

log() { echo -e "\033[1;32m[*]\033[0m $*"; }
warn() { echo -e "\033[1;33m[!]\033[0m $*"; }
err() { echo -e "\033[1;31m[x]\033[0m $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  err "Ce script doit être lancé avec sudo."
  exit 1
fi

# --- 1. Détection de l'interface réseau ---------------------------------
IFACE="${1:-}"
if [[ -z "$IFACE" ]]; then
  log "Détection automatique de l'interface host-only (192.168.56.0/24)..."
  IFACE=$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.56\./ {print $2; exit}')
fi

if [[ -z "$IFACE" ]]; then
  err "Impossible de détecter automatiquement l'interface réseau."
  err "Relancez avec : sudo $0 <nom_interface>  (ex. sudo $0 enp0s8)"
  ip -o -4 addr show
  exit 1
fi
log "Interface réseau utilisée : $IFACE"

# --- 2. Installation de Suricata ----------------------------------------
log "Installation de Suricata..."
apt-get update -qq
apt-get install -y suricata >/dev/null

# --- 3. Configuration de l'interface d'écoute ---------------------------
if [[ ! -f "$SURICATA_YAML" ]]; then
  err "Fichier $SURICATA_YAML introuvable, installation de Suricata probablement échouée."
  exit 1
fi

log "Configuration de l'interface af-packet dans suricata.yaml..."
cp -n "$SURICATA_YAML" "${SURICATA_YAML}.bak" || true

# Remplace la première interface déclarée sous af-packet par celle détectée
python3 - "$SURICATA_YAML" "$IFACE" <<'PYEOF'
import sys, re

path, iface = sys.argv[1], sys.argv[2]
with open(path) as f:
    content = f.read()

# Remplace la ligne "interface: <quelque chose>" juste après "af-packet:"
pattern = re.compile(r'(af-packet:\s*\n\s*-\s*interface:\s*)\S+')
new_content, n = pattern.subn(r'\g<1>' + iface, content, count=1)

if n == 0:
    print("WARN: motif af-packet/interface non trouvé, à vérifier manuellement.", file=sys.stderr)
else:
    with open(path, 'w') as f:
        f.write(new_content)
    print(f"OK: interface af-packet réglée sur {iface}")
PYEOF

# --- 4. Mise à jour des règles (Emerging Threats) -----------------------
log "Téléchargement et mise à jour des règles Suricata (suricata-update)..."
suricata-update >/dev/null

# --- 5. Règle locale à seuil pour détecter les scans SYN furtifs --------
mkdir -p "$RULES_DIR"
if ! grep -q "sid:${SID};" "$LOCAL_RULES" 2>/dev/null; then
  log "Ajout de la règle locale de détection de scan de ports (sid:${SID})..."
  cat >> "$LOCAL_RULES" <<EOF
alert tcp any any -> \$HOME_NET any (msg:"LOCAL Possible Port Scan (SYN flood from single source)"; flags:S; threshold:type threshold, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:${SID}; rev:1;)
EOF
else
  log "Règle locale (sid:${SID}) déjà présente, pas de doublon ajouté."
fi

if ! grep -q "^\s*-\s*local.rules\s*$" "$SURICATA_YAML"; then
  log "Ajout de local.rules à la liste des rule-files..."
  sed -i '/^rule-files:/a\  - local.rules' "$SURICATA_YAML"
else
  log "local.rules déjà référencé dans suricata.yaml."
fi

# --- 6. Vérification de la configuration --------------------------------
log "Vérification de la configuration Suricata (dry-run)..."
if ! suricata -T -c "$SURICATA_YAML" -v 2>&1 | tail -5; then
  err "La configuration Suricata semble invalide. Vérifiez $SURICATA_YAML manuellement."
  exit 1
fi

# --- 7. Démarrage du service ---------------------------------------------
log "Activation et démarrage du service Suricata..."
systemctl enable --now suricata
sleep 2
systemctl status suricata --no-pager | head -10

# --- 8. Intégration avec l'agent Wazuh -----------------------------------
if [[ ! -f "$OSSEC_CONF" ]]; then
  warn "Agent Wazuh introuvable ($OSSEC_CONF absent) : intégration ignorée."
  warn "Installez l'agent Wazuh puis relancez ce script, ou ajoutez manuellement :"
  warn '  <localfile><log_format>json</log_format><location>/var/log/suricata/eve.json</location></localfile>'
else
  if grep -q "suricata/eve.json" "$OSSEC_CONF"; then
    log "L'agent Wazuh lit déjà /var/log/suricata/eve.json."
  else
    log "Ajout de la source Suricata dans ossec.conf..."
    cp -n "$OSSEC_CONF" "${OSSEC_CONF}.bak" || true
    sed -i 's#</ossec_config>#  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/suricata/eve.json</location>\n  </localfile>\n</ossec_config>#' "$OSSEC_CONF"
  fi

  log "Redémarrage de l'agent Wazuh..."
  systemctl restart wazuh-agent
fi

# --- 9. Résumé ------------------------------------------------------------
echo
log "Installation terminée."
echo "  - Interface surveillée : $IFACE"
echo "  - Fichier d'alertes     : /var/log/suricata/eve.json"
echo "  - Règle locale ajoutée  : sid:${SID} (détection de scan de ports)"
echo
echo "Pour tester : lancez un scan Nmap depuis Kali, puis vérifiez :"
echo "  sudo tail -f /var/log/suricata/eve.json | grep '\"event_type\":\"alert\"'"
echo "et consultez le dashboard Wazuh (Threat Hunting) sur la période du scan."
