#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=monitor_common.sh
source "$SCRIPT_DIR/monitor_common.sh"

load_monitor
probe_sites

header="Heartbeat at $(date '+%Y-%m-%d %H:%M %Z')"
report=$header
for index in "${!SITES[@]}"; do
    site=${SITES[index]}
    read -r status < "$WORK_DIR/$index"
    if is_healthy "$status"; then
        line="✅ $site — HTTP $status"
    elif [[ "$status" == 000 ]]; then
        line="⚠️ $site — no HTTP response"
    else
        line="❌ $site — HTTP $status"
    fi
    if (( ${#report} + ${#line} + 1 > 3500 )); then
        send_telegram "$report"
        report=$header
    fi
    report+=$'\n'"$line"
done
send_telegram "$report"
