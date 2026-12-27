#!/usr/bin/env bash

umask 077

load_monitor() {
    local mode=${1:-notify}
    local env_file=${MONITOR_ENV_FILE:-"$SCRIPT_DIR/.env"}
    local sites_file=${MONITOR_SITES_FILE:-"$SCRIPT_DIR/sites.local.txt"}
    local site authority
    local -A seen=()

    if [[ -f "$env_file" ]]; then
        # shellcheck source=/dev/null
        source "$env_file"
    fi
    if [[ "$mode" == notify && ( ! ${BOT_TOKEN:-} =~ ^[0-9]+:[A-Za-z0-9_-]+$ || ! ${CHAT_ID:-} =~ ^-?[1-9][0-9]*$ ) ]]; then
        printf 'Set a valid BOT_TOKEN and CHAT_ID in the monitor environment.\n' >&2
        return 1
    fi
    if [[ ! -r "$sites_file" ]]; then
        printf 'Site list is missing or unreadable.\n' >&2
        return 1
    fi

    SITES=()
    while IFS= read -r site || [[ -n "$site" ]]; do
        site=${site%$'\r'}
        [[ "$site" =~ ^[[:space:]]*($|\#) ]] && continue
        if [[ ! "$site" =~ ^https?://([^/?#]+) || "$site" =~ [[:space:][:cntrl:]] || ${#site} -gt 1000 ]]; then
            printf 'Expected an HTTP or HTTPS URL on each site list line.\n' >&2
            return 1
        fi
        authority=${site#*://}
        authority=${authority%%[/?#]*}
        if [[ "$authority" == *@* ]]; then
            printf 'Site URLs must omit credentials.\n' >&2
            return 1
        fi
        [[ ${seen["$site"]+yes} ]] && continue
        seen["$site"]=1
        SITES+=("$site")
    done < "$sites_file"
    if (( ${#SITES[@]} == 0 )); then
        printf 'The site list is empty.\n' >&2
        return 1
    fi

    TOR_PROXY=${MONITOR_TOR_PROXY:-127.0.0.1:9050}
    STATE_DIR=${MONITOR_STATE_DIR:-"$SCRIPT_DIR/.runtime/site-monitor"}
    SNAPSHOT_MAX_AGE_SECONDS=${MONITOR_SNAPSHOT_MAX_AGE_SECONDS:-180}
    if [[ ! "$SNAPSHOT_MAX_AGE_SECONDS" =~ ^[1-9][0-9]{0,5}$ ]]; then
        SNAPSHOT_MAX_AGE_SECONDS=180
    fi
    JITTER_SECONDS=${MONITOR_JITTER_SECONDS:-0}
    if [[ ! "$JITTER_SECONDS" =~ ^[0-9]{1,3}$ ]]; then
        JITTER_SECONDS=0
    fi
    BATCH_DELAY_MS=${MONITOR_BATCH_DELAY_MS:-0}
    if [[ ! "$BATCH_DELAY_MS" =~ ^[0-9]{1,4}$ ]]; then
        BATCH_DELAY_MS=0
    fi
}

apply_monitor_jitter() {
    local delay
    if (( JITTER_SECONDS > 0 )); then
        delay=$(( RANDOM % (JITTER_SECONDS + 1) ))
        if (( delay > 0 )); then
            sleep "$delay"
        fi
    fi
}

is_onion() {
    local authority=${1#*://}
    authority=${authority%%[/?#]*}
    authority=${authority%%:*}
    [[ "${authority,,}" == *.onion ]]
}

is_healthy() {
    [[ "$1" =~ ^[23][0-9][0-9]$ || "$1" == 401 || "$1" == 403 || "$1" == 429 ]]
}

probe_site() {
    local site=$1 status
    local -a proxy=()
    if is_onion "$site"; then
        proxy=(--socks5-hostname "$TOR_PROXY" --noproxy '')
    fi
    if ! status=$(curl --disable "${proxy[@]}" --silent --globoff --output /dev/null \
        --write-out '%{http_code}' --max-time 15 -- "$site"); then
        status=000
    fi
    printf '%s\n' "$status"
}

probe_sites() {
    local index batch_size=8 delay_ms
    STATUSES=()
    WORK_DIR=$(mktemp -d)
    trap 'rm -rf -- "$WORK_DIR"' EXIT
    for index in "${!SITES[@]}"; do
        probe_site "${SITES[index]}" > "$WORK_DIR/$index" &
        if (( (index + 1) % batch_size == 0 )); then
            wait
            if (( BATCH_DELAY_MS > 0 && index + 1 < ${#SITES[@]} )); then
                delay_ms=$(( (RANDOM % BATCH_DELAY_MS) + 50 ))
                sleep "$(printf '%d.%03d' $(( delay_ms / 1000 )) $(( delay_ms % 1000 )))"
            fi
        fi
    done
    wait
    for index in "${!SITES[@]}"; do
        read -r 'STATUSES[index]' < "$WORK_DIR/$index"
    done
    CHECKED_AT=$(date +%s)
}

write_snapshot() {
    local index
    printf 'v1\t%s\n' "$CHECKED_AT" || return 1
    for index in "${!SITES[@]}"; do
        printf '%s\t%s\n' "${STATUSES[index]}" "${SITES[index]}" || return 1
    done
}

save_snapshot() (
    local temporary mode=${MONITOR_SNAPSHOT_MODE:-0600}
    if [[ "$mode" != 0600 && "$mode" != 0640 ]]; then
        printf 'MONITOR_SNAPSHOT_MODE must be 0600 or 0640.\n' >&2
        return 1
    fi
    temporary=$(mktemp -- "$STATE_DIR/.sites.tsv.XXXXXX") || return 1
    trap 'rm -f -- "$temporary"' EXIT
    write_snapshot > "$temporary" || return 1
    chmod "$mode" -- "$temporary" || return 1
    mv -fT -- "$temporary" "$STATE_DIR/sites.tsv"
)

read_fresh_snapshot() {
    local now=$1 version timestamp index status site trailing
    IFS=$'\t' read -r version timestamp || return 1
    [[ "$version" == v1 && "$timestamp" =~ ^[1-9][0-9]{0,9}$ ]] || return 1
    (( now >= timestamp && now - timestamp <= SNAPSHOT_MAX_AGE_SECONDS )) || return 1

    STATUSES=()
    for index in "${!SITES[@]}"; do
        IFS=$'\t' read -r status site || return 1
        [[ "$status" =~ ^[0-9]{3}$ && "$site" == "${SITES[index]}" ]] || return 1
        STATUSES[index]=$status
    done
    if IFS= read -r trailing || [[ -n "$trailing" ]]; then
        return 1
    fi
    CHECKED_AT=$timestamp
}

send_telegram() {
    local body=${1//\\/\\\\} retries=${2:-0}
    local response http_code curl_status=0 result=1
    body=${body//\"/\\\"}
    body=${body//$'\n'/\\n}
    response=$(mktemp) || return 1
    # Pass credentials through stdin to keep them out of curl's arguments.
    http_code=$(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\ndata-urlencode = "chat_id=%s"\ndata-urlencode = "text=%s"\n' \
        "$BOT_TOKEN" "$CHAT_ID" "$body" | curl --disable --config - --silent \
        --connect-timeout 5 --max-time 15 --retry "$retries" --retry-connrefused --retry-max-time 45 \
        --max-filesize 65536 --output "$response" --write-out '%{http_code}') || curl_status=$?
    if [[ ! "$http_code" =~ ^[0-9]{3}$ ]]; then
        http_code=000
    fi
    if (( curl_status != 0 )) || [[ "$http_code" != 2[0-9][0-9] ]]; then
        printf 'Telegram message delivery failed (HTTP %s, curl exit %s).\n' "$http_code" "$curl_status" >&2
    elif python3 -c '
import json
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        response = json.load(stream)
except (OSError, ValueError):
    sys.exit(1)
sys.exit(not isinstance(response, dict) or response.get("ok") is not True)
' "$response"; then
        result=0
    else
        printf 'Telegram did not confirm delivery (HTTP %s).\n' "$http_code" >&2
    fi
    rm -f -- "$response"
    return "$result"
}
