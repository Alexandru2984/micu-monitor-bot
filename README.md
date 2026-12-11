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

## Tests

```bash
.venv/bin/python -m unittest -v
```

The tests use synthetic credentials and stub network requests. Keep real credentials, chat IDs, local site lists and logs outside version control.
