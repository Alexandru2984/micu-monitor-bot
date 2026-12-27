# micu-monitor-bot

A self-hosted Telegram bot for Cloudflare analytics and Linux server diagnostics. It provides traffic and DNS charts, HTTP status breakdowns, CPU, memory and disk usage, periodic alerts for traffic spikes and HTTP 5xx responses, and a daily PDF report. The Telegram menu currently uses Romanian labels.

## Setup

Use Linux and Python 3.14. Create a Telegram bot and obtain the numeric chat ID of the private chat you want to authorize. In Cloudflare, create an API token with zone-level **Analytics Read** access to your zone and obtain its zone ID.

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

On first setup, create a root-owned credentials file outside the checkout. The user's primary group gets read access. Replace each placeholder before starting the bot.

```bash
sudo install -d -o root -g "$(id -gn)" -m 0750 /etc/micu-monitor-bot
sudo install -o root -g "$(id -gn)" -m 0640 credentials.example.json /etc/micu-monitor-bot/credentials.json
sudoedit /etc/micu-monitor-bot/credentials.json
```

Run the bot as an unprivileged user with a writable runtime directory. Set `CF_BOT_NGINX_ERROR_LOG` to the Nginx error log path if you use that menu item. The bot user needs read access to that file.

```bash
CF_BOT_CREDENTIALS=/etc/micu-monitor-bot/credentials.json \
  CF_BOT_RUNTIME_DIR="$PWD/.runtime" \
  .venv/bin/python cf_analytics_bot.py
```

Open the configured private Telegram chat and send `/start`. Run one polling instance per bot token. The alert job runs every five minutes and the PDF report runs at 07:00 Europe/Bucharest.

A traffic spike is reported once per Cloudflare hour. Newly observed 5xx groups are summarized in one Telegram message. A group can alert again after it leaves the recent Cloudflare results and reappears. Both checks can retry after failed Telegram delivery while the condition still applies.

## Website checks

The Bash scripts can send availability alerts and heartbeat reports to a Telegram chat. They run independently of the Python bot. They require Bash 5, curl, `flock`, the usual Linux core utilities, and Python 3 with its standard library.

```bash
install -m 0600 .env.example .env
cp sites.example.txt sites.local.txt
```

Edit `.env` with the bot token and chat ID. This is a local Bash configuration file. List your URLs in `sites.local.txt`, one per line. Blank lines and lines that start with `#` are skipped. Use URLs that are safe to include in Telegram messages. The scripts validate HTTPS certificates by default. For `.onion` URLs, they use the local Tor SOCKS listener and resolve the hostname through Tor.

Run `./check_sites.sh` and `./heartbeat.sh`, or schedule them in cron. For example, run the checker every minute and the heartbeat twice an hour from an absolute path. Repeated alerts for a site have a 30-minute cooldown. A Tor probe that receives no HTTP response triggers an alert after three consecutive checks.

The checker records incidents in `incidents.sqlite3` in its state directory. A successful check closes an incident and triggers a recovery message if Telegram accepted an earlier failure alert. The duration runs from the first observed failure to the first healthy result. Failed deliveries are retried on later checks when applicable. Each run sends up to 20 notifications, prioritizing recoveries. Resolved incidents and incidents for removed sites are kept for 90 days. On the first run with a new database, the checker imports cooldowns for sites that still fail and preserves ongoing Tor failure counts from the previous state directory. It supports both hashed markers and the original hostname-based markers, which stay on disk.

The checker atomically replaces `sites.tsv` in the monitor state directory after each run. The file is private to the checker account by default. The heartbeat reuses it when the site list matches and the results are at most three minutes old. It runs its own probes when a current snapshot is unavailable.

The scripts count a message as delivered after Telegram confirms it. The heartbeat retries transient transport and HTTP failures up to three times. It logs the site count after successful delivery and reports the HTTP and curl codes on failure.

Set `MONITOR_ENV_FILE`, `MONITOR_SITES_FILE`, `MONITOR_STATE_DIR` or `MONITOR_TOR_PROXY` to override the local defaults.

The Telegram **Site-uri** button and `/sites` command read the saved results. The reply shows the last check time and lists affected sites first. Results older than three minutes are marked as stale. Send `/start` to refresh an existing Telegram keyboard.

Use **Probleme** or `/sites probleme` to see checks with HTTP errors or no response, including Tor probes still waiting for confirmation. Use `/sites example.com` to find monitored sites by hostname. These filters use the latest saved check.

The **Incidente** button opens active incidents and recent recoveries. Use `/incidents 24h`, `/incidents 7d` or `/incidents 30d` to change the history window. Active incidents show the duration observed as of the latest recorded check. Sites removed from the list are labeled as removed. The site overview also shows the observed duration alongside active incidents.

When the checker and bot run under the same account with the default paths, they share the snapshot automatically. If you set `MONITOR_STATE_DIR` for the checker, give the bot the same setting or point `MONITOR_SNAPSHOT_FILE` directly to the checker’s `sites.tsv` using an absolute path.

The bot opens `incidents.sqlite3` read-only next to the snapshot. Set `MONITOR_INCIDENT_DB` in the bot environment if you store it at another absolute path.

### Monitor watchdog

Set `MONITOR_WATCHDOG_SECONDS=300` in the bot environment to receive a Telegram alert when website checks stop publishing fresh results. The bot checks about once a minute and sends a recovery message after a fresh snapshot appears. Missing, unreadable or invalid snapshots must remain unavailable for the configured interval. Set the value to `0` to disable the watchdog, which is the default.

The watchdog saves delivery state in the systemd state directory when available, or in the bot runtime directory. Set `MONITOR_WATCHDOG_STATE_FILE` to a writable file path in a persistent directory to retain that state across restarts in other environments.

For separate accounts, use a state directory owned by the checker, with a shared group and mode `2750` so new files inherit the group. Give the bot traversal access to the parent directories and set `MONITOR_SNAPSHOT_MODE=0640` in the checker environment. This gives the group read access to the snapshot and incident database while the other state files remain private.

## Preflight checks

Use the real site list to check connectivity, TLS and Tor before scheduling a checker. Probe mode prints the versioned snapshot to standard output and exits before opening the persistent state directory or sending Telegram messages. It works without Telegram credentials. Treat the output as private when it contains internal or Tor addresses.

```bash
MONITOR_SITES_FILE=/path/to/sites.local.txt ./check_sites.sh --probe-only
```

On the bot side, run the preflight as the same account and with the same environment as the intended service. The first command checks the local credential file and environment. The second also requires a fresh snapshot and incident database. Both exit before starting polling.

```bash
.venv/bin/python cf_analytics_bot.py --check-config
.venv/bin/python cf_analytics_bot.py --check-monitor-state
```

## Release staging

Build the bot and cron-script payloads from the same checked-out revision:

```bash
python3 scripts/stage_release.py /path/to/new-release-staging
```

The destination must not exist. The command creates `bot/` and `scripts/`
subdirectories, including the incident writer and snapshot parser in the
standalone scripts payload. It copies only runtime source and example files,
without local credentials, runtime data, tests or a virtual environment.
Use these payloads for both release directories; install Python dependencies
from the bot payload's requirements file in its own virtual environment.
Staging does not activate a release or restart any service.

## Tests

```bash
.venv/bin/python -m unittest -v
```

The tests use synthetic credentials and stub network requests. Keep real credentials, chat IDs, local site lists and logs outside version control.
