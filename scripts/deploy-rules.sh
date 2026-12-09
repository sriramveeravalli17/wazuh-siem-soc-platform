#!/usr/bin/env bash
# deploy-rules.sh - validated deployment of custom Wazuh rules/decoders with rollback.
#
# Lesson baked in: a `set -e` + "grep for error" gate once passed a broken rule and
# left the manager down. This version checks analysisd's EXIT CODE, also greps for
# "will be ignored|invalid", and rolls back if the manager fails to come back up.
set -uo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OSSEC=/var/ossec
BACKUP="$OSSEC/backup/ruleset-$(date +%Y%m%d-%H%M%S)"

log() { echo "[$(date +%T)] $*"; }

rollback() {
  log "ROLLBACK -> restoring $BACKUP"
  rm -rf "$OSSEC/etc/rules" "$OSSEC/etc/decoders"
  cp -a "$BACKUP/rules" "$BACKUP/decoders" "$OSSEC/etc/"
  systemctl restart wazuh-manager
  systemctl is-active --quiet wazuh-manager && log "rollback OK, manager running" \
    || log "CRITICAL: manager still down after rollback"
  exit 1
}

[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }

# 1. Backup (abort if it fails - never deploy without a restore point)
mkdir -p "$BACKUP" && cp -a "$OSSEC/etc/rules" "$OSSEC/etc/decoders" "$BACKUP/" \
  || { log "Backup failed - aborting, nothing changed"; exit 1; }
log "Backup written to $BACKUP"

# 2. Install
install -o wazuh -g wazuh -m 660 "$REPO_DIR"/rules/*.xml    "$OSSEC/etc/rules/"
install -o wazuh -g wazuh -m 660 "$REPO_DIR"/decoders/*.xml "$OSSEC/etc/decoders/"
log "Installed $(ls "$REPO_DIR"/rules/*.xml | wc -l) rule files, $(ls "$REPO_DIR"/decoders/*.xml | wc -l) decoder files"

# 3. Validate with analysisd test mode
out="$("$OSSEC/bin/wazuh-analysisd" -t 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] || grep -qiE "error|critical|will be ignored|invalid" <<<"$out"; then
  log "Validation FAILED (rc=$rc):"; echo "$out"
  rollback
fi
log "Validation passed"

# 4. Restart and confirm
systemctl restart wazuh-manager
sleep 10
systemctl is-active --quiet wazuh-manager || { log "Manager failed to start"; rollback; }
log "Deployed successfully"
