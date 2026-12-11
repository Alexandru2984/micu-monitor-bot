#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=monitor_common.sh
source "$SCRIPT_DIR/monitor_common.sh"

load_monitor
mkdir -p -- "$STATE_DIR"
exec 9>"$STATE_DIR/check.lock"
flock -n -E 75 9 || {
    result=$?
    if (( result == 75 )); then
        exit 0
    fi
    exit "$result"
}
probe_sites

now=$CHECKED_AT
local_time=$(date -d "@$now" '+%Y-%m-%d %H:%M %Z')
send_error=0
if ! save_snapshot; then
    printf 'Could not save the website status snapshot.\n' >&2
    send_error=1
fi
for index in "${!SITES[@]}"; do
    site=${SITES[index]}
    status=${STATUSES[index]}
    key=$(printf '%s' "$site" | sha256sum)
    alert_file="$STATE_DIR/${key%% *}.alert"
    tor_file="$STATE_DIR/${key%% *}.tor"

    if is_onion "$site" && [[ "$status" == 000 ]]; then
        failures=0
        if [[ -f "$tor_file" ]]; then
            read -r failures < "$tor_file" || failures=0
        fi
        case "$failures" in
            1|2) (( failures += 1 )) ;;
            3) ;;
            *) failures=1 ;;
        esac
        printf '%s\n' "$failures" > "$tor_file"
        (( failures >= 3 )) || continue
        printf -v message 'Tor probe failed\n%s\nNo HTTP response in three consecutive checks. Last attempt at %s.' "$site" "$local_time"
    else
        rm -f -- "$tor_file"
        if is_healthy "$status"; then
            rm -f -- "$alert_file"
            continue
        fi
        if [[ "$status" == 000 ]]; then
            printf -v message 'Site probe failed\n%s\nNo HTTP response at %s.' "$site" "$local_time"
        else
            printf -v message 'Site probe failed\n%s\nHTTP %s at %s.' "$site" "$status" "$local_time"
        fi
    fi

    last=0
    if [[ -f "$alert_file" ]]; then
        read -r last < "$alert_file" || last=0
    fi
    if [[ "$last" =~ ^[1-9][0-9]{0,11}$ ]] && (( now - last < 1800 )); then
        continue
    fi
    if send_telegram "$message"; then
        printf '%s\n' "$now" > "$alert_file"
    else
        send_error=1
    fi
done
exit "$send_error"
