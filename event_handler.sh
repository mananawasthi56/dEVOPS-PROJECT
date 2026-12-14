#!/usr/bin/env bash
# Deliberately non-destructive: logs the confirmed HARD/CRITICAL event.
# Add an approved Ansible invocation only after testing and access controls.
STATE="${1:-}"
STATE_TYPE="${2:-}"
SERVICE="${3:-}"
HOST="${4:-}"
LOG_FILE="/var/log/infraguard-events.log"

if [[ "$STATE" == "CRITICAL" && "$STATE_TYPE" == "HARD" ]]; then
  printf '%s remediation_candidate host=%s service=%s state=%s/%s\n' \
    "$(date -Is)" "$HOST" "$SERVICE" "$STATE_TYPE" "$STATE" >> "$LOG_FILE"
fi
exit 0
