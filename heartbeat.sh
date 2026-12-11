#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=monitor_common.sh
source "$SCRIPT_DIR/monitor_common.sh"

load_monitor
now=$(date +%s)
if [[ ! -r "$STATE_DIR/sites.tsv" ]] || ! read_fresh_snapshot "$now" < "$STATE_DIR/sites.tsv"; then
    probe_sites
fi

header="Heartbeat — checked at $(date -d "@$CHECKED_AT" '+%Y-%m-%d %H:%M %Z')"
report=$header
for index in "${!SITES[@]}"; do
    site=${SITES[index]}
    status=${STATUSES[index]}
    if is_healthy "$status"; then
        line="✅ $site — HTTP $status"
    elif [[ "$status" == 000 ]]; then
        line="⚠️ $site — no HTTP response"
    else
        line="❌ $site — HTTP $status"
    fi
    if (( ${#report} + ${#line} + 1 > 3500 )); then
        send_telegram "$report" 3
        report=$header
    fi
    report+=$'\n'"$line"
done
send_telegram "$report" 3
printf 'Heartbeat delivered for %s sites.\n' "${#SITES[@]}"
