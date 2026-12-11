#!/usr/bin/env bash

umask 077

load_monitor() {
    local env_file=${MONITOR_ENV_FILE:-"$SCRIPT_DIR/.env"}
    local sites_file=${MONITOR_SITES_FILE:-"$SCRIPT_DIR/sites.local.txt"}
    local site authority
    local -A seen=()

    if [[ -f "$env_file" ]]; then
        # shellcheck source=/dev/null
        source "$env_file"
    fi
    if [[ ! ${BOT_TOKEN:-} =~ ^[0-9]+:[A-Za-z0-9_-]+$ || ! ${CHAT_ID:-} =~ ^-?[1-9][0-9]*$ ]]; then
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
}

is_onion() {
    local authority=${1#*://}
    authority=${authority%%[/?#]*}
    [[ "${authority%%:*}" == *.onion ]]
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
    local index
    WORK_DIR=$(mktemp -d)
    trap 'rm -rf -- "$WORK_DIR"' EXIT
    for index in "${!SITES[@]}"; do
        probe_site "${SITES[index]}" > "$WORK_DIR/$index" &
        if (( (index + 1) % 12 == 0 )); then
            wait
        fi
    done
    wait
}

send_telegram() {
    local body=${1//\\/\\\\}
    body=${body//\"/\\\"}
    body=${body//$'\n'/\\n}
    # Pass credentials through stdin to keep them out of curl's arguments.
    if ! printf 'url = "https://api.telegram.org/bot%s/sendMessage"\ndata-urlencode = "chat_id=%s"\ndata-urlencode = "text=%s"\n' \
        "$BOT_TOKEN" "$CHAT_ID" "$body" | curl --disable --config - --silent --fail --max-time 15 --output /dev/null; then
        printf 'Telegram message delivery failed.\n' >&2
        return 1
    fi
}
