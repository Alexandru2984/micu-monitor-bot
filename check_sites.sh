#!/usr/bin/env bash

set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=monitor_common.sh
source "$SCRIPT_DIR/monitor_common.sh"

mode=notify
if [[ ${1:-} == --probe-only ]]; then
    mode=probe
    shift
fi
if (( $# != 0 )); then
    printf 'Usage: %s [--probe-only]\n' "${0##*/}" >&2
    exit 2
fi
load_monitor "$mode"
if [[ "$mode" == probe ]]; then
    probe_sites
    write_snapshot
    exit
fi

mkdir -p -- "$STATE_DIR"
exec 9>"$STATE_DIR/check.lock"
flock -n -E 75 9 || {
    result=$?
    if (( result == 75 )); then
        exit 0
    fi
    exit "$result"
}
apply_monitor_jitter
probe_sites

exit_status=0
incident_mode=${MONITOR_SNAPSHOT_MODE:-0600}
if ! save_snapshot; then
    printf 'Could not save the website status snapshot.\n' >&2
    exit_status=1
    incident_mode=0600
fi

incidents="$SCRIPT_DIR/site_incidents.py"
if ! write_snapshot | python3 "$incidents" observe "$STATE_DIR" "$incident_mode" > "$WORK_DIR/notifications"; then
    exit 1
fi
while IFS=$'\t' read -r -d '' id kind timestamp message; do
    if ! send_telegram "$message" || ! python3 "$incidents" delivered "$STATE_DIR" "$id" "$kind" "$timestamp"; then
        exit_status=1
    fi
done < "$WORK_DIR/notifications"
exit "$exit_status"
